"""Synth-level tests for the optional Direct Connect path and the generated on-prem config."""

from __future__ import annotations

import dataclasses

import pytest

from hybrid_network.config import DirectConnectConfig, NetworkConfig
from hybrid_network.onprem_config import OnPremParams, outputs_from_template, render_frr, render_iosxe
from tests.test_network_stack import logical_id, synth
from tools import render_examples


@pytest.fixture(scope="module")
def dx_built():
    return synth(direct_connect=DirectConnectConfig(connection_id="dxcon-EXAMPLE1"))


@pytest.fixture(scope="module")
def dx_template(dx_built):
    return dx_built[1]


@pytest.fixture(scope="module")
def dx_stack(dx_built):
    return dx_built[0]


def _ref(stack, construct) -> dict:
    return {"Ref": logical_id(stack, construct)}


def test_direct_connect_is_optional():
    _, template = synth()
    for kind in ("DirectConnectGateway", "DirectConnectGatewayAssociation", "TransitVirtualInterface"):
        template.resource_count_is(f"AWS::DirectConnect::{kind}", 0)


def test_dx_gateway_has_its_own_asn(dx_template):
    template = dx_template
    template.resource_count_is("AWS::DirectConnect::DirectConnectGateway", 1)
    template.has_resource_properties("AWS::DirectConnect::DirectConnectGateway", {"AmazonSideAsn": "64600"})


def test_dx_gateway_associates_with_the_tgw(dx_stack, dx_template):
    template = dx_template
    template.has_resource_properties(
        "AWS::DirectConnect::DirectConnectGatewayAssociation",
        {
            "AssociatedGatewayId": _ref(dx_stack, dx_stack.tgw),
            "DirectConnectGatewayId": {
                "Fn::GetAtt": [logical_id(dx_stack, dx_stack.direct_connect.gateway), "DirectConnectGatewayId"]
            },
        },
    )


def test_dx_advertises_exactly_what_the_vpn_advertises(dx_stack, dx_template):
    """Over DX, on-prem learns the association's allowed prefixes; over the VPN, the on-prem
    table's routes. If they differed in length, the longer prefix would win on-prem whatever
    the local preference, and DX-primary would silently break for that range."""
    (assoc,) = dx_template.find_resources("AWS::DirectConnect::DirectConnectGatewayAssociation").values()
    allowed = assoc["Properties"]["AllowedPrefixesToDirectConnectGateway"]
    onprem_routes = dx_template.find_resources(
        "AWS::EC2::TransitGatewayRoute",
        {"Properties": {"TransitGatewayRouteTableId": _ref(dx_stack, dx_stack.onprem_rt)}},
    )
    assert sorted(allowed) == sorted(r["Properties"]["DestinationCidrBlock"] for r in onprem_routes.values())
    assert "0.0.0.0/0" not in allowed


def test_transit_vif_peers_with_onprem_asn(dx_template):
    dx_template.has_resource_properties(
        "AWS::DirectConnect::TransitVirtualInterface",
        {
            "ConnectionId": "dxcon-EXAMPLE1",
            "Vlan": 100,
            "Mtu": 8500,
            "BgpPeers": [
                {
                    "AddressFamily": "ipv4",
                    "Asn": "65000",
                    "AmazonAddress": "169.254.100.1/30",
                    "CustomerAddress": "169.254.100.2/30",
                }
            ],
        },
    )


def test_transit_vif_needs_a_connection_id():
    # Gateway and association alone are valid; the VIF needs a physical circuit.
    _, template = synth(direct_connect=DirectConnectConfig())
    template.resource_count_is("AWS::DirectConnect::DirectConnectGatewayAssociation", 1)
    template.resource_count_is("AWS::DirectConnect::TransitVirtualInterface", 0)


def test_dx_attachment_lookup_filters_on_dx_gateway(dx_stack, dx_template):
    lookups = {k: v for k, v in dx_template.find_resources("Custom::AWS").items() if k.startswith("DxAttachmentLookup")}
    assert len(lookups) == 1
    (lookup,) = lookups.values()
    create = str(lookup["Properties"]["Create"])
    assert "direct-connect-gateway" in create
    assert logical_id(dx_stack, dx_stack.direct_connect.gateway) in create
    assert logical_id(dx_stack, dx_stack.direct_connect.association) in lookup["DependsOn"]


def _assoc_and_props(stack, template, lookup_prefix):
    def from_lookup(resources):
        return [r for r in resources.values() if lookup_prefix in str(r["Properties"]["TransitGatewayAttachmentId"])]

    assocs = from_lookup(template.find_resources("AWS::EC2::TransitGatewayRouteTableAssociation"))
    props = from_lookup(template.find_resources("AWS::EC2::TransitGatewayRouteTablePropagation"))
    return assocs, props


@pytest.mark.parametrize("lookup", ["DxAttachmentLookup", "VpnAttachmentLookup"])
def test_onprem_attachments_use_onprem_table_and_propagate_only_to_firewall(dx_stack, dx_template, lookup):
    assocs, props = _assoc_and_props(dx_stack, dx_template, lookup)
    assert [a["Properties"]["TransitGatewayRouteTableId"] for a in assocs] == [_ref(dx_stack, dx_stack.onprem_rt)]
    assert [p["Properties"]["TransitGatewayRouteTableId"] for p in props] == [_ref(dx_stack, dx_stack.firewall_rt)]


def test_firewall_table_learns_onprem_from_both_paths(dx_stack, dx_template):
    props = dx_template.find_resources(
        "AWS::EC2::TransitGatewayRouteTablePropagation",
        {"Properties": {"TransitGatewayRouteTableId": _ref(dx_stack, dx_stack.firewall_rt)}},
    )
    assert len(props) == 5  # shared + prod + dev + VPN + DX gateway
    for table in (dx_stack.spoke_rt, dx_stack.onprem_rt):
        assert (
            dx_template.find_resources(
                "AWS::EC2::TransitGatewayRouteTablePropagation",
                {"Properties": {"TransitGatewayRouteTableId": _ref(dx_stack, table)}},
            )
            == {}
        )


def test_dx_without_vpn_still_gets_the_onprem_table():
    stack, template = synth(onprem_public_ip=None, direct_connect=DirectConnectConfig())
    template.resource_count_is("AWS::EC2::VPNConnection", 0)
    template.has_resource_properties(
        "AWS::EC2::TransitGatewayRoute",
        {"TransitGatewayRouteTableId": _ref(stack, stack.onprem_rt), "DestinationCidrBlock": "10.0.0.0/8"},
    )
    assocs, _ = _assoc_and_props(stack, template, "DxAttachmentLookup")
    assert len(assocs) == 1


def test_vpn_tunnel_inside_cidrs_are_fixed(dx_template):
    dx_template.has_resource_properties(
        "AWS::EC2::VPNConnection",
        {
            "VpnTunnelOptionsSpecifications": [
                {"TunnelInsideCidr": "169.254.10.0/30"},
                {"TunnelInsideCidr": "169.254.11.0/30"},
            ]
        },
    )


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"tgw_asn": 64600}, "ASNs must all differ"),
        ({"onprem_bgp_asn": 64600}, "ASNs must all differ"),
        ({"direct_connect": DirectConnectConfig(allowed_prefixes=("0.0.0.0/0",))}, "default route"),
        ({"direct_connect": DirectConnectConfig(allowed_prefixes=("172.16.0.0/12",))}, "outside the cloud supernet"),
        ({"direct_connect": DirectConnectConfig(allowed_prefixes=("10.1.0.0/16",))}, "must equal the VPN"),
        ({"direct_connect": DirectConnectConfig(allowed_prefixes=())}, "must equal the VPN"),
        (
            {"direct_connect": DirectConnectConfig(allowed_prefixes=("10.0.0.0/8", "10.1.0.0/16"))},
            "must equal the VPN",
        ),
    ],
)
def test_config_rejects_unsafe_dx_settings(overrides, message):
    base = {"direct_connect": DirectConnectConfig()} | overrides
    with pytest.raises(ValueError, match=message):
        dataclasses.replace(NetworkConfig(), **base)


# ------------------------------------------------------- generated on-prem config


@pytest.fixture(scope="module")
def params(dx_template) -> OnPremParams:
    return OnPremParams.from_outputs(outputs_from_template(dx_template.to_json()))


def test_params_come_from_stack_outputs(params):
    assert params.asn == 65000
    assert params.from_aws == ("10.0.0.0/8",)
    assert [(p.kind, str(p.local), str(p.remote), p.remote_asn) for p in params.peers] == [
        ("dx", "169.254.100.2/30", "169.254.100.1", 64600),
        ("vpn", "169.254.10.2/30", "169.254.10.1", 64512),
        ("vpn", "169.254.11.2/30", "169.254.11.1", 64512),
    ]


@pytest.mark.parametrize("render", [render_frr, render_iosxe])
def test_rendered_policy_prefers_dx(params, render):
    text = render(params)
    blocks = {b.splitlines()[0]: b for b in text.split("!\n") if b.startswith("route-map")}
    assert "set local-preference 200" in blocks["route-map DX-IN permit 10"]
    assert "set local-preference 100" in blocks["route-map VPN-IN permit 10"]
    assert "set as-path prepend 65000 65000 65000" in blocks["route-map VPN-OUT permit 10"]
    assert "as-path prepend" not in blocks["route-map DX-OUT permit 10"]
    assert "set metric 100" in blocks["route-map DX-OUT permit 10"]
    assert "set metric 200" in blocks["route-map VPN-OUT permit 10"]
    # Every neighbor has both an inbound and outbound policy.
    for peer in params.peers:
        tag = peer.kind.upper()
        assert f"neighbor {peer.remote} route-map {tag}-IN in" in text
        assert f"neighbor {peer.remote} route-map {tag}-OUT out" in text


def test_vpn_only_render_has_no_dx_peer():
    _, template = synth()
    text = render_frr(OnPremParams.from_outputs(outputs_from_template(template.to_json())))
    assert "DX-IN" not in text and "169.254.100.1" not in text
    assert "neighbor 169.254.10.1 remote-as 64512" in text


def test_checked_in_examples_are_current():
    for name, text in render_examples.render().items():
        on_disk = (render_examples.EXAMPLES / name).read_text(encoding="utf-8")
        assert on_disk == text, f"examples/onprem/{name} is stale: run `python -m tools.render_examples`"
