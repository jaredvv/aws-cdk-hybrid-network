"""Render the on-prem router's BGP config (FRR or Cisco IOS-XE) from the stack's outputs.

DX primary / VPN backup, in both directions:

* on-prem -> AWS: routes learned over DX get a higher local preference than the same
  routes learned over the VPN, so the router sends traffic over DX while it is up.
* AWS -> on-prem: the on-prem prefix is advertised on both paths, unchanged in length.
  Over the VPN it carries an AS-path prepend and a higher MED. On a transit gateway the
  route source already decides (DX-gateway-propagated beats VPN-propagated for the same
  prefix, and AS path/MED are compared only within one source), so the prepend and MED
  are defence in depth: they keep DX preferred if the same policy is reused with a
  virtual private gateway or another device that compares BGP attributes across paths.

Only BGP, prefix filters and peering interfaces are rendered. IPsec (outside IPs,
pre-shared keys, crypto profiles) comes from the device config AWS generates for the VPN,
and the transit VIF's BGP key from the Direct Connect console.

Usage:
    cdk synth && python -m hybrid_network.onprem_config --template cdk.out/HybridNetwork.template.json
    cdk deploy --outputs-file out.json && python -m hybrid_network.onprem_config --outputs-file out.json
"""

from __future__ import annotations

import argparse
import ipaddress
import json
from dataclasses import dataclass
from pathlib import Path

from .config import BgpPolicy


@dataclass(frozen=True)
class Peer:
    name: str
    kind: str  # "dx" or "vpn"
    local: ipaddress.IPv4Interface
    remote: ipaddress.IPv4Address
    remote_asn: int


@dataclass(frozen=True)
class OnPremParams:
    asn: int
    onprem_cidr: str
    from_aws: tuple[str, ...]
    peers: tuple[Peer, ...]
    dx_vlan: int | None = None

    @staticmethod
    def from_outputs(outputs: dict[str, str]) -> OnPremParams:
        peers: list[Peer] = []
        from_aws = [outputs["CloudSupernet"]]
        dx_vlan = None
        if "DxGatewayAsn" in outputs:
            amazon = ipaddress.ip_interface(outputs["DxVifAmazonAddress"])
            peers.append(
                Peer(
                    "aws-dx-transit-vif",
                    "dx",
                    ipaddress.ip_interface(outputs["DxVifCustomerAddress"]),
                    amazon.ip,
                    int(outputs["DxGatewayAsn"]),
                )
            )
            from_aws += [p for p in outputs["DxAllowedPrefixes"].split(",") if p not in from_aws]
            dx_vlan = int(outputs["DxVifVlan"])
        if "VpnTunnelInsideCidrs" in outputs:
            for i, cidr in enumerate(outputs["VpnTunnelInsideCidrs"].split(","), start=1):
                net = ipaddress.ip_network(cidr)
                # AWS takes the first host of each tunnel's inside /30, the customer the second.
                peers.append(
                    Peer(
                        f"aws-vpn-tunnel{i}",
                        "vpn",
                        ipaddress.ip_interface(f"{net[2]}/{net.prefixlen}"),
                        net[1],
                        int(outputs["TgwAsn"]),
                    )
                )
        return OnPremParams(int(outputs["OnPremBgpAsn"]), outputs["OnPremCidr"], tuple(from_aws), tuple(peers), dx_vlan)


def outputs_from_template(template: dict) -> dict[str, str]:
    """Literal outputs from a synthesized template (no deploy needed)."""
    return {k: v["Value"] for k, v in template.get("Outputs", {}).items() if isinstance(v["Value"], str)}


def outputs_from_outputs_file(data: dict, stack: str = "HybridNetwork") -> dict[str, str]:
    """Outputs from `cdk deploy --outputs-file`."""
    return data[stack]


def _header(flavor: str) -> list[str]:
    return [
        f"! On-prem BGP for DX primary / VPN backup ({flavor}).",
        "! Generated from the HybridNetwork stack outputs by hybrid_network/onprem_config.py.",
        "! Not deployed or lab-tested.",
        "! IPsec settings come from the AWS-generated VPN device config; the DX BGP key from the DX console.",
        "!",
    ]


def _route_maps(p: OnPremParams, policy: BgpPolicy, kinds: set[str]) -> list[str]:
    prepend = " ".join([str(p.asn)] * policy.vpn_prepend)
    out = []
    if "dx" in kinds:
        out += [
            "route-map DX-IN permit 10",
            " match ip address prefix-list FROM-AWS",
            f" set local-preference {policy.dx_local_pref}",
            "!",
            "route-map DX-OUT permit 10",
            " match ip address prefix-list ONPREM",
            f" set metric {policy.dx_med}",
            "!",
        ]
    if "vpn" in kinds:
        out += [
            "route-map VPN-IN permit 10",
            " match ip address prefix-list FROM-AWS",
            f" set local-preference {policy.vpn_local_pref}",
            "!",
            "route-map VPN-OUT permit 10",
            " match ip address prefix-list ONPREM",
            f" set as-path prepend {prepend}",
            f" set metric {policy.vpn_med}",
            "!",
        ]
    return out


def _prefix_lists(p: OnPremParams) -> list[str]:
    # Exact matches only: accepting a more specific prefix on one path would beat the
    # local-preference policy, because longest prefix is decided first.
    lines = [f"ip prefix-list ONPREM seq 5 permit {p.onprem_cidr}"]
    lines += [f"ip prefix-list FROM-AWS seq {5 * i} permit {c}" for i, c in enumerate(p.from_aws, start=1)]
    return [*lines, "!"]


def render_frr(p: OnPremParams, policy: BgpPolicy | None = None) -> str:
    policy = policy or BgpPolicy()
    kinds = {peer.kind for peer in p.peers}
    lines = _header("FRR")
    for peer in p.peers:
        ifname = f"eth1.{p.dx_vlan}" if peer.kind == "dx" else f"vti-{peer.name.rsplit('-', 1)[1]}"
        lines += [f"interface {ifname}", f" description {peer.name}", f" ip address {peer.local}", "!"]
    lines += _prefix_lists(p)
    lines += _route_maps(p, policy, kinds)
    lines += [f"ip route {p.onprem_cidr} blackhole", "!", f"router bgp {p.asn}"]
    for peer in p.peers:
        lines += [
            f" neighbor {peer.remote} remote-as {peer.remote_asn}",
            f" neighbor {peer.remote} description {peer.name}",
        ]
        if peer.kind == "dx":
            lines += [f" neighbor {peer.remote} password <DX-BGP-KEY>", f" neighbor {peer.remote} bfd"]
        else:
            lines.append(f" neighbor {peer.remote} timers 10 30")
    lines += [" !", " address-family ipv4 unicast", f"  network {p.onprem_cidr}", "  maximum-paths 2"]
    for peer in p.peers:
        tag = peer.kind.upper()
        lines += [
            f"  neighbor {peer.remote} route-map {tag}-IN in",
            f"  neighbor {peer.remote} route-map {tag}-OUT out",
        ]
    lines += [" exit-address-family", "!"]
    return "\n".join(lines) + "\n"


def render_iosxe(p: OnPremParams, policy: BgpPolicy | None = None) -> str:
    policy = policy or BgpPolicy()
    kinds = {peer.kind for peer in p.peers}
    onprem = ipaddress.ip_network(p.onprem_cidr)
    lines = _header("Cisco IOS-XE")
    for peer in p.peers:
        if peer.kind == "dx":
            lines += [
                f"interface GigabitEthernet0/0/1.{p.dx_vlan}",
                f" description {peer.name}",
                f" encapsulation dot1Q {p.dx_vlan}",
                f" ip address {peer.local.ip} {peer.local.netmask}",
                " bfd interval 300 min_rx 300 multiplier 3",
                "!",
            ]
        else:
            n = peer.name.rsplit("tunnel", 1)[1]
            lines += [
                f"interface Tunnel{n}",
                f" description {peer.name}",
                f" ip address {peer.local.ip} {peer.local.netmask}",
                " ip tcp adjust-mss 1379",
                "!",
            ]
    lines += _prefix_lists(p)
    lines += _route_maps(p, policy, kinds)
    lines += [f"ip route {onprem.network_address} {onprem.netmask} Null0", "!", f"router bgp {p.asn}"]
    lines.append(" bgp log-neighbor-changes")
    for peer in p.peers:
        lines += [
            f" neighbor {peer.remote} remote-as {peer.remote_asn}",
            f" neighbor {peer.remote} description {peer.name}",
        ]
        if peer.kind == "dx":
            lines += [f" neighbor {peer.remote} password <DX-BGP-KEY>", f" neighbor {peer.remote} fall-over bfd"]
        else:
            lines.append(f" neighbor {peer.remote} timers 10 30 30")
    lines += [" !", " address-family ipv4", f"  network {onprem.network_address} mask {onprem.netmask}"]
    lines.append("  maximum-paths 2")
    for peer in p.peers:
        tag = peer.kind.upper()
        lines += [
            f"  neighbor {peer.remote} activate",
            f"  neighbor {peer.remote} route-map {tag}-IN in",
            f"  neighbor {peer.remote} route-map {tag}-OUT out",
        ]
    lines += [" exit-address-family", "!"]
    return "\n".join(lines) + "\n"


RENDERERS = {"frr": render_frr, "iosxe": render_iosxe}


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument("--template", type=Path, help="synthesized template, e.g. cdk.out/HybridNetwork.template.json")
    src.add_argument("--outputs-file", type=Path, help="JSON written by `cdk deploy --outputs-file`")
    parser.add_argument("--stack", default="HybridNetwork")
    parser.add_argument("--flavor", choices=sorted(RENDERERS), default="frr")
    args = parser.parse_args(argv)
    if args.template:
        outputs = outputs_from_template(json.loads(args.template.read_text()))
    else:
        outputs = outputs_from_outputs_file(json.loads(args.outputs_file.read_text()), args.stack)
    print(RENDERERS[args.flavor](OnPremParams.from_outputs(outputs)), end="")


if __name__ == "__main__":
    main()
