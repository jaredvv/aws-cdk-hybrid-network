"""Which path wins: the route-selection model on the TGW and on the on-prem router.

TGW rules modelled from AWS's documented route evaluation order (see route_model.py).
"""

from __future__ import annotations

import pytest

from hybrid_network.config import BgpPolicy, NetworkConfig
from hybrid_network.route_model import Route, Source, onprem_select, tgw_select

CFG = NetworkConfig()
POLICY = BgpPolicy()
ONPREM_AS, TGW_AS, DXGW_AS = CFG.onprem_bgp_asn, CFG.tgw_asn, 64600
HOST = "192.168.10.5"
PREPEND = (ONPREM_AS,) * (1 + POLICY.vpn_prepend)


def dx(prefix="192.168.0.0/16", as_path=(ONPREM_AS,), med=POLICY.dx_med, via="dx"):
    return Route(prefix, Source.DX_GATEWAY, via, as_path=as_path, med=med)


def vpn(prefix="192.168.0.0/16", as_path=PREPEND, med=POLICY.vpn_med, via="vpn-tunnel1"):
    return Route(prefix, Source.VPN, via, as_path=as_path, med=med)


# ------------------------------------------------------ TGW: AWS -> on-prem


def test_dx_beats_vpn_for_the_same_prefix():
    sel = tgw_select([vpn(), vpn(via="vpn-tunnel2"), dx()], HOST)
    assert sel.via == ("dx",)
    assert sel.decided_by == "route source priority"


def test_vpn_prepend_is_not_what_makes_dx_win():
    # AS path is compared only within one route source: an unprepended VPN route with a
    # shorter path than DX still loses to DX.
    sel = tgw_select([vpn(as_path=(ONPREM_AS,), med=0), dx(as_path=(ONPREM_AS,) * 4, med=500)], HOST)
    assert sel.via == ("dx",)


def test_more_specific_vpn_prefix_beats_dx():
    """The trap: advertise a /24 only over the VPN and that /24 goes over the VPN, whatever
    the BGP policy. Only the rest of the /16 uses DX."""
    routes = [dx(), vpn(prefix="192.168.10.0/24")]
    assert tgw_select(routes, "192.168.10.5").via == ("vpn-tunnel1",)
    assert tgw_select(routes, "192.168.10.5").decided_by == "longest prefix"
    assert tgw_select(routes, "192.168.20.5").via == ("dx",)


def test_dx_failure_fails_over_to_both_vpn_tunnels():
    # DX BGP down -> DX routes withdrawn -> the VPN routes become active, ECMP over both tunnels.
    sel = tgw_select([vpn(), vpn(via="vpn-tunnel2")], HOST)
    assert set(sel.via) == {"vpn-tunnel1", "vpn-tunnel2"}


def test_without_vpn_ecmp_tied_tunnels_have_no_guaranteed_order():
    sel = tgw_select([vpn(), vpn(via="vpn-tunnel2")], HOST, vpn_ecmp=False)
    assert sel.decided_by.startswith("tie")


def test_prepend_picks_between_two_dx_paths():
    # Two VIFs (e.g. two DX locations) on one DX gateway: prepend on the backup VIF.
    sel = tgw_select([dx(via="dx-a"), dx(via="dx-b", as_path=(ONPREM_AS,) * 3)], HOST)
    assert sel.via == ("dx-a",)
    assert sel.decided_by == "AS path length"


def test_med_breaks_a_dx_tie_on_equal_as_path():
    sel = tgw_select([dx(via="dx-a", med=200), dx(via="dx-b", med=100)], HOST)
    assert sel.via == ("dx-b",)
    assert sel.decided_by == "MED"


def test_dx_default_med_is_zero():
    # No MED sent on DX counts as 0, so it beats any explicit MED on an equal path.
    sel = tgw_select([dx(via="dx-a", med=None), dx(via="dx-b", med=50)], HOST)
    assert sel.via == ("dx-a",)


def test_identical_dx_paths_are_ecmp():
    sel = tgw_select([dx(via="dx-a"), dx(via="dx-b")], HOST)
    assert set(sel.via) == {"dx-a", "dx-b"}


def test_static_route_beats_propagated_dx():
    static = Route("192.168.0.0/16", Source.STATIC, "blackhole")
    assert tgw_select([dx(), static], HOST).via == ("blackhole",)


def test_vpc_propagated_beats_dx_for_an_overlapping_prefix():
    # An on-prem advertisement that overlaps a VPC CIDR exactly does not hijack the VPC.
    routes = [Route("10.1.0.0/16", Source.VPC, "prod"), dx(prefix="10.1.0.0/16")]
    assert tgw_select(routes, "10.1.0.10").via == ("prod",)


def test_no_route():
    assert tgw_select([dx()], "172.16.0.1") is None


@pytest.mark.parametrize(
    ("dx_len", "vpn_len", "dest", "winner"),
    [
        (16, 16, "192.168.10.5", "dx"),
        (16, 24, "192.168.10.5", "vpn-tunnel1"),
        (16, 24, "192.168.99.5", "dx"),
        (24, 16, "192.168.10.5", "dx"),
        (24, 16, "192.168.99.5", "vpn-tunnel1"),  # outside the DX /24: only the VPN covers it
        (8, 16, "192.168.10.5", "vpn-tunnel1"),
    ],
)
def test_prefix_length_matrix(dx_len, vpn_len, dest, winner):
    def net(length):
        return f"192.168.{10 if length >= 24 else 0}.0/{length}" if length >= 16 else f"192.0.0.0/{length}"

    assert tgw_select([dx(prefix=net(dx_len)), vpn(prefix=net(vpn_len))], dest).via == (winner,)


# --------------------------------------------------- on-prem: on-prem -> AWS


def from_aws(kind, prefix="10.0.0.0/8", via=None):
    if kind == "dx":
        return Route(prefix, Source.DX_GATEWAY, via or "dx", as_path=(DXGW_AS,), local_pref=POLICY.dx_local_pref)
    return Route(prefix, Source.VPN, via or "vpn-tunnel1", as_path=(TGW_AS,), local_pref=POLICY.vpn_local_pref)


def test_onprem_prefers_dx_by_local_preference():
    sel = onprem_select([from_aws("vpn"), from_aws("vpn", via="vpn-tunnel2"), from_aws("dx")], "10.1.0.10")
    assert sel.via == ("dx",)
    assert sel.decided_by == "local preference"


def test_local_preference_beats_a_shorter_as_path():
    longer_dx = Route("10.0.0.0/8", Source.DX_GATEWAY, "dx", as_path=(DXGW_AS, DXGW_AS, DXGW_AS), local_pref=200)
    assert onprem_select([from_aws("vpn"), longer_dx], "10.1.0.10").via == ("dx",)


def test_onprem_uses_vpn_when_dx_is_withdrawn():
    sel = onprem_select([from_aws("vpn"), from_aws("vpn", via="vpn-tunnel2")], "10.1.0.10")
    assert set(sel.via) == {"vpn-tunnel1", "vpn-tunnel2"}  # maximum-paths 2 in the rendered config


def test_onprem_more_specific_from_vpn_beats_local_preference():
    # Why the rendered prefix lists match exactly: a /16 accepted over the VPN would win.
    routes = [from_aws("dx"), from_aws("vpn", prefix="10.1.0.0/16")]
    assert onprem_select(routes, "10.1.0.10").via == ("vpn-tunnel1",)
