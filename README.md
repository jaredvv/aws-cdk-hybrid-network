# aws-cdk-hybrid-network

A hub-and-spoke **hybrid cloud network** in AWS CDK (Python): Transit Gateway, centralized inspection with AWS Network Firewall, Site-to-Site VPN with BGP to on-prem, an optional **Direct Connect** gateway and transit VIF with a DX-primary / VPN-backup BGP policy, and hybrid DNS. Every packet between VPCs, and between on-prem and the cloud, is routed through the firewall. The test suite checks that routing, and what the firewall does with representative flows, from the synthesized template without needing an AWS account.

> **Nothing in this repo has been deployed to AWS.** Everything below is checked by synthesizing the CloudFormation template (with CloudFormation schema validation) and by pure-Python tests. Claims are labelled **verified** (a test in this repo checks it), **AWS docs** (taken from AWS documentation, not tested here), or **inferred** (my reasoning, not tested).

![ci](https://github.com/jaredvv/aws-cdk-hybrid-network/actions/workflows/ci.yml/badge.svg)

```mermaid
flowchart LR
  OP[On-prem<br/>192.168.0.0/16<br/>AS 65000] -- "IPsec + BGP<br/>(2 tunnels, ECMP)<br/>backup" --> TGW
  OP -. "transit VIF + BGP<br/>(optional, primary)" .-> DXGW((DX gateway<br/>AS 64600))
  DXGW -. "association<br/>allowed: 10.0.0.0/8" .-> TGW
  subgraph AWS
    TGW((Transit Gateway<br/>AS 64512))
    P[prod VPC<br/>10.1.0.0/16] --- TGW
    D[dev VPC<br/>10.2.0.0/16] --- TGW
    S[shared VPC<br/>10.0.0.0/16<br/>Resolver inbound] --- TGW
    TGW -- appliance mode --- I
    subgraph I[inspection VPC 10.100.0.0/16]
      FW[AWS Network Firewall<br/>Suricata, strict order]
    end
  end
```

## Routing design

The Transit Gateway's default route table is turned off. Three route tables steer traffic instead:

| TGW route table | Associated | Learns by propagation | Static |
|---|---|---|---|
| **spokes** | prod, dev, shared | nothing | `0.0.0.0/0` → inspection attachment |
| **on-prem** | VPN, DX gateway (if enabled) | nothing | `10.0.0.0/8` (cloud supernet) → inspection attachment |
| **firewall** | inspection VPC | prod, dev, shared, VPN (BGP), DX gateway (BGP) | none |

The VPN gets its own table because the TGW advertises the routes in a VPN attachment's associated table to the customer gateway over BGP. Sharing the spokes table would advertise `0.0.0.0/0` to on-prem, which could pull on-prem internet traffic into a design with no internet egress. The on-prem table holds only the cloud supernet, so that is all on-prem learns.

So the path for **dev → prod** is: dev subnet → TGW (spokes table: default to inspection) → TGW subnet → firewall endpoint → firewall subnet → TGW (firewall table: 10.1.0.0/16 via prod) → prod. Return traffic is symmetric because **appliance mode** pins both directions of a flow to the same AZ.

Because nothing propagates into the spokes or on-prem tables, there is no route that skips the firewall. A test checks this.

## Direct Connect: DX primary, VPN backup (optional)

Off by default. `-c direct_connect=true` adds a Direct Connect gateway (ASN 64600) and its association with the TGW; `-c dx_connection_id=dxcon-...` also adds a **transit VIF** on that connection (VLAN 100, MTU 8500, BGP to AS 65000 on `169.254.100.1/30` ↔ `.2`). The gateway and association need no physical circuit; the VIF does. Code: [`hybrid_network/direct_connect.py`](hybrid_network/direct_connect.py).

### What each side learns

| Direction | Over the VPN | Over DX |
|---|---|---|
| AWS → on-prem advertises | the VPN's associated TGW table: `10.0.0.0/8` | the association's **allowed prefixes** (not the TGW table), from the DX gateway ASN: set to the same `10.0.0.0/8` |
| on-prem → AWS advertises | `192.168.0.0/16`, AS path prepended ×3, MED 200 | `192.168.0.0/16`, MED 100 |
| Lands in TGW table | firewall table (propagated) | firewall table (propagated) |

The DX gateway attachment is placed exactly like the VPN: associated with the on-prem table and propagating only into the firewall table, so DX traffic is inspected too (**verified**). The allowed prefixes must equal the on-prem table's routes (**verified**): if DX advertised a /16 and the VPN the /8, on-prem would send traffic for that /16 over DX and the rest over the VPN, whatever the policy says. Allowed prefixes that differ from what the VPN advertises (a more specific prefix, an extra one, a default route, anything outside the cloud supernet) are rejected at synth time, as are colliding ASNs (**verified**). That DX advertises allowed prefixes rather than the TGW table is from the AWS docs.

### Route preference on the TGW (AWS → on-prem)

With both up, the firewall table holds `192.168.0.0/16` twice. From AWS's documented TGW route evaluation order (**AWS docs**; the model in [`route_model.py`](hybrid_network/route_model.py) encodes it and its tests are **verified** against the model, not against a TGW):

1. **Longest prefix** first, across all sources.
2. Same prefix: by **source**: static > prefix-list > VPC-propagated > **DX-gateway-propagated** > Connect > VPN over DX > **VPN-propagated** > peering. (The AWS list has a few more sources, such as system routes for 1:1 NAT and Client VPN; the model leaves out ones this design doesn't use.)
3. Only **within one source**: shorter AS path, then lower MED (default 0 on DX, 100 on VPN), then eBGP over iBGP.
4. Still tied: ECMP over VPN tunnels (ECMP is on); over DX only if the AS path is identical.

So DX beats VPN for the same prefix **because of step 2, not the prepend**. The VPN prepend and MED are compared only against other VPN routes, so on a TGW they change nothing between DX and VPN. They stay in the config as defence in depth, for a virtual private gateway or another device that compares attributes across paths. Prepend and MED do decide between two **DX** paths (two VIFs or two locations on one DX gateway), which the model tests show.

The real way to break DX-primary is step 1: a more specific prefix on the VPN only (say `192.168.10.0/24`) wins over the DX `/16` for that range. The on-prem config advertises the same prefix on both paths, and a test shows the failure case.

### On-prem policy (on-prem → AWS)

The on-prem router learns `10.0.0.0/8` from DX (AS path `64600`) and from both VPN tunnels (AS path `64512`). It sets **local preference 200 on DX, 100 on the VPN**, which is evaluated before AS path, so DX wins; `maximum-paths 2` load-shares over both tunnels when DX is gone. Inbound prefix lists match **exactly** what AWS should advertise, so a more specific route learned on one path can't override local preference.

Example configs, generated from the stack's outputs (ASNs, peer addresses, VLAN, prefixes) by [`hybrid_network/onprem_config.py`](hybrid_network/onprem_config.py):

- [`examples/onprem/frr.conf`](examples/onprem/frr.conf) (FRR)
- [`examples/onprem/iosxe.cfg`](examples/onprem/iosxe.cfg) (Cisco IOS-XE)

They cover BGP, route-maps, prefix lists and the peering interfaces only. IPsec comes from the device config AWS generates for the VPN; the DX BGP key from the DX console. They are rendered and checked by tests (**verified**: local-pref, prepend and MED on the right neighbours; the checked-in files match a fresh render), but **not loaded onto a router**.

```bash
npx aws-cdk synth -c direct_connect=true
python -m hybrid_network.onprem_config --template cdk.out/HybridNetwork.template.json --flavor frr
# after a real deploy: cdk deploy --outputs-file out.json, then --outputs-file out.json
```

### Failover and failback (inferred unless noted)

| Event | AWS → on-prem | on-prem → AWS |
|---|---|---|
| DX up, VPN up | DX (source priority) | DX (local-pref 200) |
| DX circuit or BGP down | DX routes withdrawn; the VPN routes become active, ECMP over both tunnels. A backup route only becomes active once the DX route is no longer advertised (**AWS docs**) | DX route withdrawn; VPN routes (local-pref 100), `maximum-paths 2` |
| DX restored | DX route re-propagated and preferred again (failback is automatic, no dampening) | DX preferred again |

- **Detection time** decides the outage. BFD on the VIF (rendered for IOS-XE as 300 ms × 3; the FRR config enables BFD with its default profile) detects a dead link in about a second; without it, the BGP hold timer (commonly 90 s on DX) is the upper bound. The VPN peers use the 10 s / 30 s timers that AWS's generated VPN configs use.
- **Stateful firewall:** the AWS Network Firewall sits after the TGW for both paths, and appliance mode keeps a flow on one AZ, so a DX → VPN switch doesn't change which firewall endpoint sees the flow. Existing flows should survive; an on-prem stateful firewall that sees the return traffic arrive on a different interface may not.
- **MTU:** the VIF runs 8500, the VPN about 1400 after IPsec overhead. Flows that relied on jumbo frames over DX need working path MTU discovery or MSS clamping (the IOS-XE render sets `ip tcp adjust-mss 1379` on the tunnels; FRR has no MSS setting, so on a Linux router that needs an iptables `TCPMSS` rule, which the FRR render doesn't include) after failover.
- **Asymmetry:** both directions fail over independently. Briefly during convergence, or permanently if prefixes differ between paths, traffic can go out over DX and return over the VPN.

## Security policy

The firewall policy is **default deny** (`aws:drop_strict`, so not even a connection-opening packet gets through unless a rule passes it) with **strict rule ordering**, and every decision is logged (alert + flow logs to CloudWatch):

| Rule (in order) | Action |
|---|---|
| **dev → prod (anything, including ICMP)** | **drop** (the first rule) |
| on-prem → cloud ICMP, ICMP between VPCs | pass |
| on-prem → prod TCP 22/443 | pass |
| on-prem → dev TCP (any port) | pass |
| any VPC → shared services DNS (TCP/UDP 53) and HTTPS | pass |
| on-prem → shared services DNS (TCP/UDP 53), for the Resolver inbound endpoint | pass |
| everything else | drop + alert |

## Hybrid DNS

- A Route 53 private hosted zone (`lab.internal`) is associated with every VPC.
- A **Resolver inbound endpoint** in the shared VPC (two AZs) lets on-prem DNS servers conditionally forward `lab.internal`. Its security group only allows 53/udp+tcp from the on-prem range.
- **DNSSEC validation** is on in every VPC.
- **VPC flow logs** on every VPC.

## Tests

`pytest` synthesizes the stack and asserts the design, not only the resource counts:

- TGW auto-association/propagation is disabled, and no route propagates into the spokes table
- every workload subnet defaults to the TGW; inspection TGW subnets default to the firewall endpoint
- the inspection attachment, and only that one, uses appliance mode
- the firewall policy is strict default-deny with strict ordering; Suricata SIDs are unique
- **what the firewall decides** for 13 representative flows (on-prem DNS to the Resolver passes, dev → prod is dropped even for ICMP, on-prem → prod RDP is dropped, ...), using a small evaluator of the rule set rather than checking that a rule string exists
- on-prem learns only the cloud supernet from the TGW, never a default route
- the VPN uses BGP (not static routes), and leaving it out still produces a valid stack
- the Resolver endpoint only accepts DNS from on-prem
- **Direct Connect** (synth): the DX gateway's ASN, its association with the TGW, the transit VIF's BGP peer, the DX attachment associated with the on-prem table and propagating only into the firewall table, the allowed prefixes equal to what the VPN advertises, DX optional and usable without the VPN, unsafe settings rejected
- **on-prem config**: generated from the stack outputs, local-pref/prepend/MED on the right neighbours, and the checked-in examples match a fresh render
- **route-selection model** ([`tests/test_route_model.py`](tests/test_route_model.py)): which path wins on the TGW and on the on-prem router for given prefixes, prefix lengths, AS-path prepends, MEDs and failures (DX over VPN for the same prefix, a VPN /24 beating a DX /16, prepend not deciding DX vs VPN, MED and prepend deciding between two DX paths, failover to ECMP over both tunnels)

CloudFormation schema validation runs as part of synthesis and fails the build on errors. It caught a real bug while I was building this: the typed `OptionsProperty` for TGW attachments emits camelCase keys that CloudFormation rejects.

An independent review later caught three design bugs the first version of these tests missed, because they checked that rules and security groups existed rather than what happened to traffic: on-prem DNS queries to the Resolver were dropped by the firewall (the security group allowed them, but no firewall rule did), the VPN shared the spokes table and so would have advertised a default route to on-prem, and `aws:drop_established` let connection-opening packets through. All three are fixed and now tested by behaviour. These are synthesized-template tests: they prove the configuration, not a deployed network.

## Use it

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
pytest                        # no AWS account needed
npx aws-cdk synth             # writes the CloudFormation template to cdk.out/

# Deploy (costs money: Network Firewall about $0.40/h, VPN $0.05/h, TGW attachments $0.05/h each)
npx aws-cdk deploy -c onprem_public_ip=<your VPN device's public IP>
npx aws-cdk deploy -c onprem_public_ip=none     # leave out the VPN
npx aws-cdk synth -c direct_connect=true         # add the DX gateway + TGW association
npx aws-cdk synth -c dx_connection_id=dxcon-...  # ... and a transit VIF on that connection
npx aws-cdk destroy
```

Other settings (`onprem_cidr`, `private_zone`, spoke CIDRs) are in [`hybrid_network/config.py`](hybrid_network/config.py).

## Lab simplifications

- **One firewall endpoint.** Both TGW subnets send traffic to a single endpoint in the first AZ, which keeps cost down. Production would put an endpoint in each AZ and route each TGW subnet to the endpoint in its own AZ.
- **No internet egress.** There are no IGW or NAT gateways; the design covers east-west and hybrid traffic only. Adding centralized egress means a NAT gateway in the inspection VPC and a `0.0.0.0/0` route on the firewall subnets.

- **One DX connection, one location.** A resilient DX design uses two connections at two locations (and both VIFs on the same DX gateway); the model tests show how prepend or MED would pick between them, but the stack builds one VIF.

## License

MIT
