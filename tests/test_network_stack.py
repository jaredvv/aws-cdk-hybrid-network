"""Synthesizes the stack and checks the routing and security design, no AWS account needed."""

from __future__ import annotations

import dataclasses

import aws_cdk as cdk
import pytest
from aws_cdk.assertions import Match, Template

from hybrid_network.config import NetworkConfig
from hybrid_network.network_stack import SURICATA_RULES, HybridNetworkStack


def synth(**overrides) -> tuple[HybridNetworkStack, Template]:
    # Fail on CloudFormation schema violations instead of warning.
    app = cdk.App(context={"@aws-cdk/core:validateAgainstDefaultRules": True})
    config = dataclasses.replace(NetworkConfig(), **overrides)
    stack = HybridNetworkStack(app, "Test", config=config)
    return stack, Template.from_stack(stack)


@pytest.fixture(scope="module")
def built() -> tuple[HybridNetworkStack, Template]:
    return synth()


@pytest.fixture(scope="module")
def template(built) -> Template:
    return built[1]


@pytest.fixture(scope="module")
def stack(built) -> HybridNetworkStack:
    return built[0]


def logical_id(stack: HybridNetworkStack, construct) -> str:
    return stack.resolve(construct.logical_id)


# ---------------------------------------------------------- Transit Gateway


def test_tgw_does_not_auto_associate_or_propagate(template):
    # Otherwise every attachment lands in one route table and bypasses the firewall.
    template.has_resource_properties(
        "AWS::EC2::TransitGateway",
        {"DefaultRouteTableAssociation": "disable", "DefaultRouteTablePropagation": "disable"},
    )


def test_every_vpc_is_attached(template):
    template.resource_count_is("AWS::EC2::TransitGatewayAttachment", 4)  # inspection, shared, prod, dev


def test_inspection_attachment_uses_appliance_mode(template):
    attachments = template.find_resources(
        "AWS::EC2::TransitGatewayAttachment",
        {"Properties": {"Options": {"ApplianceModeSupport": "enable"}}},
    )
    assert len(attachments) == 1


def test_spoke_traffic_defaults_to_inspection(stack, template):
    template.has_resource_properties(
        "AWS::EC2::TransitGatewayRoute",
        {
            "DestinationCidrBlock": "0.0.0.0/0",
            "TransitGatewayRouteTableId": {"Ref": logical_id(stack, stack.spoke_rt)},
            "TransitGatewayAttachmentId": {"Ref": logical_id(stack, stack.inspection_attachment)},
        },
    )


def test_vpcs_associate_with_spoke_table_and_everything_propagates_to_firewall_table(stack, template):
    spoke_rt = {"Ref": logical_id(stack, stack.spoke_rt)}
    firewall_rt = {"Ref": logical_id(stack, stack.firewall_rt)}
    assocs = template.find_resources(
        "AWS::EC2::TransitGatewayRouteTableAssociation",
        {"Properties": {"TransitGatewayRouteTableId": spoke_rt}},
    )
    props = template.find_resources(
        "AWS::EC2::TransitGatewayRouteTablePropagation",
        {"Properties": {"TransitGatewayRouteTableId": firewall_rt}},
    )
    assert len(assocs) == 3  # shared + prod + dev; the VPN has its own table
    assert len(props) == 4  # shared + prod + dev + VPN


def test_onprem_learns_only_the_cloud_supernet(stack, template):
    """The TGW advertises the VPN's associated table to on-prem over BGP. A 0.0.0.0/0 there
    would be advertised as a default route and could pull on-prem internet traffic into AWS."""
    onprem_rt = {"Ref": logical_id(stack, stack.onprem_rt)}
    (assoc,) = template.find_resources(
        "AWS::EC2::TransitGatewayRouteTableAssociation",
        {"Properties": {"TransitGatewayRouteTableId": onprem_rt}},
    ).values()
    assert "VpnAttachmentLookup" in str(assoc["Properties"]["TransitGatewayAttachmentId"])
    routes = template.find_resources(
        "AWS::EC2::TransitGatewayRoute", {"Properties": {"TransitGatewayRouteTableId": onprem_rt}}
    )
    assert [
        (r["Properties"]["DestinationCidrBlock"], r["Properties"]["TransitGatewayAttachmentId"])
        for r in routes.values()
    ] == [("10.0.0.0/8", {"Ref": logical_id(stack, stack.inspection_attachment)})]
    assert (
        template.find_resources(
            "AWS::EC2::TransitGatewayRouteTablePropagation",
            {"Properties": {"TransitGatewayRouteTableId": onprem_rt}},
        )
        == {}
    )


def test_nothing_propagates_into_spoke_table(stack, template):
    # A propagated spoke route would let spoke-to-spoke traffic skip the firewall.
    spoke_rt = {"Ref": logical_id(stack, stack.spoke_rt)}
    props = template.find_resources(
        "AWS::EC2::TransitGatewayRouteTablePropagation",
        {"Properties": {"TransitGatewayRouteTableId": spoke_rt}},
    )
    assert props == {}


# --------------------------------------------------------------- VPC routing


def test_every_workload_subnet_defaults_to_tgw(stack, template):
    workload_subnets = sum(
        len(vpc.select_subnets(subnet_group_name="workload").subnets) for vpc in stack.spoke_vpcs.values()
    )
    routes = template.find_resources(
        "AWS::EC2::Route",
        {"Properties": {"DestinationCidrBlock": "0.0.0.0/0", "TransitGatewayId": Match.any_value()}},
    )
    assert len(routes) == workload_subnets == 6


def test_inspection_tgw_subnets_route_to_firewall_endpoint(template):
    routes = template.find_resources(
        "AWS::EC2::Route",
        {"Properties": {"DestinationCidrBlock": "0.0.0.0/0", "VpcEndpointId": Match.any_value()}},
    )
    assert len(routes) == 2


def test_firewall_subnet_returns_cloud_and_onprem_via_tgw(template):
    for cidr in ("10.0.0.0/8", "192.168.0.0/16"):
        template.has_resource_properties(
            "AWS::EC2::Route",
            {"DestinationCidrBlock": cidr, "TransitGatewayId": Match.any_value()},
        )


def test_no_internet_or_nat_gateways(template):
    template.resource_count_is("AWS::EC2::InternetGateway", 0)
    template.resource_count_is("AWS::EC2::NatGateway", 0)


# ---------------------------------------------------------------- firewall


def test_firewall_policy_is_default_deny_in_strict_order(template):
    template.has_resource_properties(
        "AWS::NetworkFirewall::FirewallPolicy",
        {
            "FirewallPolicy": Match.object_like(
                {
                    "StatelessDefaultActions": ["aws:forward_to_sfe"],
                    "StatelessFragmentDefaultActions": ["aws:forward_to_sfe"],
                    "StatefulEngineOptions": {"RuleOrder": "STRICT_ORDER"},
                    # drop_strict: drop_established would let SYNs and first UDP datagrams through
                    "StatefulDefaultActions": ["aws:drop_strict", "aws:alert_strict"],
                }
            )
        },
    )


def test_dev_to_prod_is_dropped_before_any_pass_to_prod():
    lines = [line for line in SURICATA_RULES.splitlines() if line]
    drop = next(i for i, line in enumerate(lines) if line.startswith("drop ip $DEV_NET any -> $PROD_NET"))
    prod_passes = [i for i, line in enumerate(lines) if line.startswith("pass") and "-> $PROD_NET" in line]
    assert all(drop < i for i in prod_passes)


def test_suricata_sids_are_unique():
    sids = [line.split("sid:")[1].split(";")[0] for line in SURICATA_RULES.splitlines() if line]
    assert len(sids) == len(set(sids))


def test_rule_variables_match_config(template):
    template.has_resource_properties(
        "AWS::NetworkFirewall::RuleGroup",
        {
            "RuleGroup": Match.object_like(
                {
                    "RuleVariables": {
                        "IPSets": Match.object_like(
                            {
                                "PROD_NET": {"Definition": ["10.1.0.0/16"]},
                                "DEV_NET": {"Definition": ["10.2.0.0/16"]},
                                "ONPREM_NET": {"Definition": ["192.168.0.0/16"]},
                            }
                        )
                    }
                }
            )
        },
    )


def test_firewall_alert_and_flow_logs(template):
    template.has_resource_properties(
        "AWS::NetworkFirewall::LoggingConfiguration",
        {
            "LoggingConfiguration": {
                "LogDestinationConfigs": [
                    Match.object_like({"LogType": "ALERT"}),
                    Match.object_like({"LogType": "FLOW"}),
                ]
            }
        },
    )


# ----------------------------------------------------------------- hybrid


def test_vpn_uses_bgp_to_the_tgw(template):
    template.has_resource_properties("AWS::EC2::CustomerGateway", {"BgpAsn": 65000, "IpAddress": "203.0.113.10"})
    template.has_resource_properties(
        "AWS::EC2::VPNConnection", {"StaticRoutesOnly": False, "TransitGatewayId": Match.any_value()}
    )


def test_vpn_can_be_disabled():
    _, template = synth(onprem_public_ip=None)
    template.resource_count_is("AWS::EC2::VPNConnection", 0)
    template.resource_count_is("AWS::EC2::CustomerGateway", 0)
    template.resource_count_is("AWS::EC2::TransitGatewayRouteTableAssociation", 4)  # 3 spokes + inspection


# -------------------------------------------------------------- DNS / logs


def test_dnssec_validation_and_flow_logs_on_every_vpc(template):
    template.resource_count_is("AWS::Route53Resolver::ResolverDNSSECConfig", 4)
    template.resource_count_is("AWS::EC2::FlowLog", 4)


def test_private_zone_shared_with_all_vpcs(template):
    zone = template.find_resources("AWS::Route53::HostedZone")
    (props,) = (r["Properties"] for r in zone.values())
    assert props["Name"] == "lab.internal."
    assert len(props["VPCs"]) == 3


def test_resolver_inbound_endpoint_only_allows_onprem_dns(template):
    endpoints = template.find_resources("AWS::Route53Resolver::ResolverEndpoint")
    (endpoint,) = (r["Properties"] for r in endpoints.values())
    assert endpoint["Direction"] == "INBOUND"
    assert len(endpoint["IpAddresses"]) == 2  # one per AZ, the minimum Route 53 allows
    sg = template.find_resources("AWS::EC2::SecurityGroup", {"Properties": {"GroupDescription": "DNS from on-prem"}})
    (props,) = (r["Properties"] for r in sg.values())
    assert {(r["IpProtocol"], r["FromPort"], r["CidrIp"]) for r in props["SecurityGroupIngress"]} == {
        ("udp", 53, "192.168.0.0/16"),
        ("tcp", 53, "192.168.0.0/16"),
    }


# ------------------------------------------------------- firewall decisions
# A small evaluator for the rule set (strict order, first match wins, default drop),
# so the tests check what actually happens to a flow, not just that a rule exists.
# It decides the packet that opens a flow; replies are left to the stateful engine's
# flow tracking (a passed flow's return traffic isn't re-evaluated), which isn't modelled here.


def _decide(proto: str, src: str, dst: str, port: int | None) -> str:
    import ipaddress

    cfg = NetworkConfig()
    nets = {
        "$HOME_NET": cfg.cloud_supernet,
        "$ONPREM_NET": cfg.onprem_cidr,
        "$SHARED_NET": cfg.shared_cidr,
        "$PROD_NET": "10.1.0.0/16",
        "$DEV_NET": "10.2.0.0/16",
    }

    def in_net(ip: str, spec: str) -> bool:
        return spec == "any" or ipaddress.ip_address(ip) in ipaddress.ip_network(nets[spec])

    def port_ok(spec: str) -> bool:
        if spec == "any":
            return True
        return port is not None and port in {int(p) for p in spec.strip("[]").split(",")}

    for line in filter(None, SURICATA_RULES.splitlines()):
        action, rproto, rsrc, _sport, _arrow, rdst, rdport = line.split(" (")[0].split()
        if rproto not in ("ip", proto):
            continue
        if in_net(src, rsrc) and in_net(dst, rdst) and port_ok(rdport):
            return action
    return "drop"  # aws:drop_strict


ONPREM, PROD, DEV, SHARED = "192.168.10.5", "10.1.0.10", "10.2.0.10", "10.0.0.53"


@pytest.mark.parametrize(
    ("proto", "src", "dst", "port", "expected"),
    [
        ("udp", ONPREM, SHARED, 53, "pass"),  # on-prem conditional forwarding to the Resolver
        ("tcp", ONPREM, SHARED, 53, "pass"),
        ("tcp", ONPREM, SHARED, 22, "drop"),
        ("tcp", ONPREM, PROD, 443, "pass"),
        ("tcp", ONPREM, PROD, 3389, "drop"),
        ("tcp", ONPREM, DEV, 8080, "pass"),
        ("udp", ONPREM, DEV, 8080, "drop"),
        ("tcp", DEV, PROD, 443, "drop"),
        ("icmp", DEV, PROD, None, "drop"),  # dev may not reach prod at all, not even ping
        ("icmp", PROD, DEV, None, "pass"),
        ("udp", PROD, SHARED, 53, "pass"),
        ("tcp", DEV, SHARED, 443, "pass"),
        ("tcp", PROD, DEV, 22, "drop"),
    ],
)
def test_firewall_decisions(proto, src, dst, port, expected):
    assert _decide(proto, src, dst, port) == expected
