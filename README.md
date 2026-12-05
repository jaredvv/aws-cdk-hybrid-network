# aws-cdk-hybrid-network

A hub-and-spoke **hybrid cloud network** in AWS CDK (Python): Transit Gateway, centralized inspection with AWS Network Firewall, Site-to-Site VPN with BGP to on-prem, and hybrid DNS. Every packet between VPCs, and between on-prem and the cloud, is routed through the firewall. The test suite checks that routing, and what the firewall does with representative flows, from the synthesized template without needing an AWS account.

![ci](https://github.com/jaredvv/aws-cdk-hybrid-network/actions/workflows/ci.yml/badge.svg)

```mermaid
flowchart LR
  OP[On-prem<br/>192.168.0.0/16<br/>AS 65000] -- "IPsec + BGP<br/>(2 tunnels, ECMP)" --> TGW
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
| **on-prem** | VPN | nothing | `10.0.0.0/8` (cloud supernet) → inspection attachment |
| **firewall** | inspection VPC | prod, dev, shared, VPN (BGP) | none |

The VPN gets its own table because the TGW advertises the routes in a VPN attachment's associated table to the customer gateway over BGP. Sharing the spokes table would advertise `0.0.0.0/0` to on-prem, which could pull on-prem internet traffic into a design with no internet egress. The on-prem table holds only the cloud supernet, so that is all on-prem learns.

So the path for **dev → prod** is: dev subnet → TGW (spokes table: default to inspection) → TGW subnet → firewall endpoint → firewall subnet → TGW (firewall table: 10.1.0.0/16 via prod) → prod. Return traffic is symmetric because **appliance mode** pins both directions of a flow to the same AZ.

Because nothing propagates into the spokes or on-prem tables, there is no route that skips the firewall. A test checks this.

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
npx aws-cdk destroy
```

Other settings (`onprem_cidr`, `private_zone`, spoke CIDRs) are in [`hybrid_network/config.py`](hybrid_network/config.py).

## Lab simplifications

- **One firewall endpoint.** Both TGW subnets send traffic to a single endpoint in the first AZ, which keeps cost down. Production would put an endpoint in each AZ and route each TGW subnet to the endpoint in its own AZ.
- **No internet egress.** There are no IGW or NAT gateways; the design covers east-west and hybrid traffic only. Adding centralized egress means a NAT gateway in the inspection VPC and a `0.0.0.0/0` route on the firewall subnets.

## License

MIT
