"""Lab settings.

Edit the defaults here, or override `onprem_public_ip`, `onprem_cidr` and
`private_zone` at deploy time with `cdk deploy -c key=value`.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace

from constructs import Node


@dataclass(frozen=True)
class SpokeConfig:
    name: str
    cidr: str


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
    private_zone: str = "lab.internal"
    tags: dict[str, str] = field(default_factory=lambda: {"project": "hybrid-network-lab"})

    @staticmethod
    def from_context(node: Node) -> NetworkConfig:
        overrides = {}
        ip = node.try_get_context("onprem_public_ip")
        if ip is not None:
            overrides["onprem_public_ip"] = None if ip in ("", "none", "None") else ip
        for key in ("onprem_cidr", "private_zone"):
            if (val := node.try_get_context(key)) is not None:
                overrides[key] = val
        return replace(NetworkConfig(), **overrides)
