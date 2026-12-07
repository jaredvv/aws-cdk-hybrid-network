"""A small, pure-Python model of route selection on both ends of the hybrid link.

`tgw_select` follows the transit gateway route evaluation order AWS documents in
"How transit gateways work" (docs.aws.amazon.com/vpc/latest/tgw/how-transit-gateways-work.html):

1. Longest prefix match.
2. For the same prefix, the attachment type: static > prefix-list > VPC-propagated >
   Direct Connect gateway-propagated > Connect > VPN over DX > VPN > peering.
3. Only among routes of the same attachment type: shorter AS path, then lower MED, then
   eBGP over iBGP. Default MED when none is sent: 0 on DX, 100 on VPN and Connect.
4. Anything still tied is ECMP where the type supports it (VPN with ECMP on; DX only when
   the AS path is identical), otherwise AWS does not guarantee an order.

`onprem_select` is the textbook BGP decision on the on-prem router for the routes it
learns from AWS: longest prefix, highest local preference, shortest AS path, lowest MED.

This is a model for reasoning and tests, not an emulator: it leaves out weight, origin,
router-id tiebreaks and everything AWS does not document.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from enum import IntEnum


class Source(IntEnum):
    """TGW route source, in AWS's priority order (lower value wins for the same prefix).

    Only the sources this design uses; AWS also ranks system (1:1 NAT), VPN concentrator and
    Client VPN routes, which slot in without changing the DX/VPN order.
    """

    STATIC = 1
    PREFIX_LIST = 2
    VPC = 3
    DX_GATEWAY = 4
    CONNECT = 5
    VPN_OVER_DX = 6
    VPN = 7
    PEERING = 8


BGP_SOURCES = {Source.DX_GATEWAY, Source.CONNECT, Source.VPN_OVER_DX, Source.VPN}
DEFAULT_MED = {Source.DX_GATEWAY: 0, Source.CONNECT: 100, Source.VPN_OVER_DX: 100, Source.VPN: 100}


@dataclass(frozen=True)
class Route:
    prefix: str
    source: Source
    via: str  # a label for the next hop / attachment, e.g. "dx", "vpn-tunnel1"
    as_path: tuple[int, ...] = ()
    med: int | None = None
    ebgp: bool = True
    local_pref: int = 100  # only used on the on-prem side

    @property
    def network(self) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
        return ipaddress.ip_network(self.prefix)

    @property
    def effective_med(self) -> int:
        return self.med if self.med is not None else DEFAULT_MED.get(self.source, 0)


@dataclass(frozen=True)
class Selection:
    winners: tuple[Route, ...]  # more than one means ECMP
    decided_by: str

    @property
    def via(self) -> tuple[str, ...]:
        return tuple(r.via for r in self.winners)


def _longest_match(routes: list[Route], destination: str) -> list[Route]:
    addr = ipaddress.ip_address(destination)
    matching = [r for r in routes if addr in r.network]
    if not matching:
        return []
    longest = max(r.network.prefixlen for r in matching)
    return [r for r in matching if r.network.prefixlen == longest]


def _narrow(candidates: list[Route], key, reason: str, decided: list[str]) -> list[Route]:
    best = min(key(r) for r in candidates)
    kept = [r for r in candidates if key(r) == best]
    if len(kept) < len(candidates) and not decided:
        decided.append(reason)
    return kept


def tgw_select(routes: list[Route], destination: str, *, vpn_ecmp: bool = True) -> Selection | None:
    """Which route a TGW route table uses for `destination`, or None if nothing matches."""
    candidates = _longest_match(routes, destination)
    if not candidates:
        return None
    decided: list[str] = []
    if len({r.network.prefixlen for r in routes if ipaddress.ip_address(destination) in r.network}) > 1:
        decided.append("longest prefix")
    candidates = _narrow(candidates, lambda r: r.source, "route source priority", decided)
    source = candidates[0].source
    if source in BGP_SOURCES:
        candidates = _narrow(candidates, lambda r: len(r.as_path), "AS path length", decided)
        candidates = _narrow(candidates, lambda r: r.effective_med, "MED", decided)
        candidates = _narrow(candidates, lambda r: not r.ebgp, "eBGP over iBGP", decided)
    if len(candidates) > 1:
        ecmp = (source in (Source.VPN, Source.VPN_OVER_DX, Source.CONNECT) and vpn_ecmp) or (
            source is Source.DX_GATEWAY and len({r.as_path for r in candidates}) == 1
        )
        if ecmp:
            return Selection(tuple(candidates), decided[0] if decided else "ECMP")
        return Selection(tuple(candidates), "tie: AWS does not guarantee an order")
    return Selection((candidates[0],), decided[0] if decided else "only route")


def onprem_select(routes: list[Route], destination: str) -> Selection | None:
    """Standard BGP best path on the on-prem router (no weight, origin or router-id)."""
    candidates = _longest_match(routes, destination)
    if not candidates:
        return None
    decided: list[str] = []
    if len({r.network.prefixlen for r in routes if ipaddress.ip_address(destination) in r.network}) > 1:
        decided.append("longest prefix")
    candidates = _narrow(candidates, lambda r: -r.local_pref, "local preference", decided)
    candidates = _narrow(candidates, lambda r: len(r.as_path), "AS path length", decided)
    candidates = _narrow(candidates, lambda r: r.med or 0, "MED", decided)
    if len(candidates) > 1:
        # Real BGP falls through to origin/router-id here, or installs all with maximum-paths.
        return Selection(tuple(candidates), "tie: later BGP tiebreaks decide")
    return Selection((candidates[0],), decided[0] if decided else "only route")
