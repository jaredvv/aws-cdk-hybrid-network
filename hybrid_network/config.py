"""Lab settings.

Edit the defaults here, or override `onprem_public_ip`, `onprem_cidr`, `private_zone`,
`direct_connect` and `dx_connection_id` at deploy time with `cdk deploy -c key=value`.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field, replace

from constructs import Node


@dataclass(frozen=True)
class SpokeConfig:
    name: str
    cidr: str


@dataclass(frozen=True)
class DirectConnectConfig:
    """Direct Connect gateway associated with the TGW, plus an optional transit VIF.

    The gateway and its TGW association need no physical circuit, so they synthesize and
    deploy on their own. The transit VIF needs a real dedicated or hosted connection
    (`connection_id`, a dxcon-/dxlag- id); leave it None and only the gateway side is built.
    """

    gateway_asn: int = 64600
    # What AWS advertises to on-prem over DX. A TGW association advertises this list, not
    # the TGW route table, so keep it identical to what the VPN advertises (the cloud
    # supernet): a longer prefix on one path would win regardless of the DX/VPN policy.
    allowed_prefixes: tuple[str, ...] = ("10.0.0.0/8",)
    connection_id: str | None = None
    vlan: int = 100
    # BGP peering addresses on the transit VIF (link-local /30, AWS side first).
    amazon_address: str = "169.254.100.1/30"
    customer_address: str = "169.254.100.2/30"
    mtu: int = 8500


@dataclass(frozen=True)
class BgpPolicy:
    """On-prem BGP policy for DX primary / VPN backup. Used by the config generator and the
    route-selection model, so the tests and the rendered router config share one source."""

    # Inbound on the on-prem router: which path it uses to reach AWS.
    dx_local_pref: int = 200
    vpn_local_pref: int = 100
    # Outbound to AWS: what AWS sees for the on-prem prefix on each path.
    dx_med: int = 100
    vpn_med: int = 200
    vpn_prepend: int = 3


@dataclass(frozen=True)
class NetworkConfig:
    inspection_cidr: str = "10.100.0.0/16"
    shared_cidr: str = "10.0.0.0/16"
    spokes: tuple[SpokeConfig, ...] = (
        SpokeConfig("prod", "10.1.0.0/16"),
        SpokeConfig("dev", "10.2.0.0/16"),
    )
    # Supernet covering every VPC; used for firewall and return routing.
    cloud_supernet: str = "10.0.0.0/8"
    onprem_cidr: str = "192.168.0.0/16"
    # Public IP of the on-prem VPN device. None skips the VPN entirely
    # (handy for a cheaper deploy). Default is a documentation address.
    onprem_public_ip: str | None = "203.0.113.10"
    onprem_bgp_asn: int = 65000
    tgw_asn: int = 64512
    # Inside (BGP peering) CIDRs of the two VPN tunnels. Fixed rather than AWS-assigned so
    # the on-prem BGP config can be generated before deploy. AWS takes the first host.
    vpn_tunnel_inside_cidrs: tuple[str, str] = ("169.254.10.0/30", "169.254.11.0/30")
    # None leaves Direct Connect out (the default).
    direct_connect: DirectConnectConfig | None = None
    bgp_policy: BgpPolicy = BgpPolicy()
    private_zone: str = "lab.internal"
    tags: dict[str, str] = field(default_factory=lambda: {"project": "hybrid-network-lab"})

    def __post_init__(self) -> None:
        if self.direct_connect is None:
            return
        dx = self.direct_connect
        asns = {"on-prem": self.onprem_bgp_asn, "TGW": self.tgw_asn, "DX gateway": dx.gateway_asn}
        if len(set(asns.values())) != len(asns):
            # eBGP needs distinct ASNs, and a repeated ASN in a path is dropped as a loop.
            raise ValueError(f"on-prem, TGW and DX gateway ASNs must all differ: {asns}")
        for prefix in dx.allowed_prefixes:
            net = ipaddress.ip_network(prefix)
            if net.prefixlen == 0:
                raise ValueError(
                    "allowed_prefixes must not include a default route; on-prem would send internet traffic to AWS"
                )
            if not net.subnet_of(ipaddress.ip_network(self.cloud_supernet)):
                raise ValueError(f"allowed prefix {prefix} is outside the cloud supernet {self.cloud_supernet}")
        if set(dx.allowed_prefixes) != {self.cloud_supernet}:
            # The VPN advertises the cloud supernet. A more specific prefix over DX would win on
            # prefix length for part of the range and split traffic whatever the BGP policy says.
            raise ValueError(
                f"allowed_prefixes {list(dx.allowed_prefixes)} must equal the VPN's [{self.cloud_supernet}]"
            )

    @property
    def onprem_attached(self) -> bool:
        return bool(self.onprem_public_ip) or self.direct_connect is not None

    @staticmethod
    def from_context(node: Node) -> NetworkConfig:
        overrides = {}
        ip = node.try_get_context("onprem_public_ip")
        if ip is not None:
            overrides["onprem_public_ip"] = None if ip in ("", "none", "None") else ip
        for key in ("onprem_cidr", "private_zone"):
            if (val := node.try_get_context(key)) is not None:
                overrides[key] = val
        dx_on = str(node.try_get_context("direct_connect")).lower() in ("true", "1", "yes")
        connection_id = node.try_get_context("dx_connection_id")
        if dx_on or connection_id:
            overrides["direct_connect"] = DirectConnectConfig(connection_id=connection_id or None)
        return replace(NetworkConfig(), **overrides)
