# aws-cdk-hybrid-network

A hub-and-spoke **hybrid cloud network** in AWS CDK (Python): Transit Gateway, centralized inspection with AWS Network Firewall, Site-to-Site VPN with BGP to on-prem, and hybrid DNS. Every packet between VPCs, and between on-prem and the cloud, passes through the firewall, and the test suite proves that from the synthesized template without needing an AWS account.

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

The Transit Gateway's default route table is turned off. Two route tables steer traffic instead:

| TGW route table | Associated | Learns by propagation | Static |
|---|---|---|---|
| **spokes** | prod, dev, shared, VPN | nothing | `0.0.0.0/0` → inspection attachment |
| **firewall** | inspection VPC | prod, dev, shared, VPN (BGP) | none |

So the path for **dev → prod** is: dev subnet → TGW (spokes table: default to inspection) → TGW subnet → firewall endpoint → firewall subnet → TGW (firewall table: 10.1.0.0/16 via prod) → prod. Return traffic is symmetric because **appliance mode** pins both directions of a flow to the same AZ.

Because nothing propagates into the spokes table, there is no route that skips the firewall. A test checks this.

## Security policy

The firewall policy is **default deny** (`aws:drop_established`) with **strict rule ordering**, and every decision is logged (alert + flow logs to CloudWatch):

| Rule | Action |
|---|---|
| on-prem → cloud ICMP, ICMP between VPCs | pass |
| **dev → prod (anything)** | **drop** (evaluated before any prod pass) |
| on-prem → prod TCP 22/443 | pass |
| on-prem → dev | pass |
| any VPC → shared services DNS/HTTPS | pass |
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
- the firewall policy is default-deny with strict ordering; the dev→prod drop comes before any pass to prod; Suricata SIDs are unique
- the VPN uses BGP (not static routes), and leaving it out still produces a valid stack
- the Resolver endpoint only accepts DNS from on-prem

CloudFormation schema validation runs as part of synthesis and fails the build on errors. It caught a real bug while I was building this: the typed `OptionsProperty` for TGW attachments emits camelCase keys that CloudFormation rejects.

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
