"""Hub-and-spoke hybrid network with centralized inspection.

    on-prem ──VPN/BGP──┐
    on-prem ──DX/BGP───┤   (optional: DX gateway + transit VIF, DX primary / VPN backup)
    prod VPC ──────────┤
    dev VPC  ──────────┼── Transit Gateway ── inspection VPC (AWS Network Firewall)
    shared VPC ────────┘

Every packet between spokes, and between on-prem and the cloud, crosses the
firewall:

* Spoke route table (VPC spokes): 0.0.0.0/0 -> inspection attachment.
* On-prem route table (VPN and DX gateway): only the cloud supernet -> inspection
  attachment. The TGW advertises this table's routes to on-prem over the VPN, so on-prem
  learns 10/8, never a default route that could pull its internet traffic into AWS. Over
  DX, on-prem learns the association's allowed prefixes instead, set to the same 10/8.
* Firewall route table (inspection VPC): learns every spoke and on-prem prefix by
  propagation, so inspected traffic goes back out to the right place. With DX and VPN
  both up, it holds the on-prem prefix twice and the TGW picks DX: for the same prefix,
  DX-gateway-propagated routes rank above VPN-propagated ones.
"""

from __future__ import annotations

from aws_cdk import (
    CfnOutput,
    Fn,
    RemovalPolicy,
    Stack,
    Tags,
)
from aws_cdk import (
    aws_ec2 as ec2,
)
from aws_cdk import (
    aws_logs as logs,
)
from aws_cdk import (
    aws_networkfirewall as nfw,
)
from aws_cdk import (
    aws_route53 as r53,
)
from aws_cdk import (
    aws_route53resolver as resolver,
)
from aws_cdk import (
    custom_resources as cr,
)
from constructs import Construct

from .config import NetworkConfig
from .direct_connect import DirectConnectAttachment

TGW_SUBNETS = "tgw"
WORKLOAD_SUBNETS = "workload"
FIREWALL_SUBNETS = "firewall"


class HybridNetworkStack(Stack):
    def __init__(self, scope: Construct, construct_id: str, *, config: NetworkConfig, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)
        self.config = config
        for key, value in config.tags.items():
            Tags.of(self).add(key, value)

        self.tgw = ec2.CfnTransitGateway(
            self,
            "TransitGateway",
            amazon_side_asn=config.tgw_asn,
            description="Hybrid network hub",
            # Route tables are managed explicitly below so traffic can be steered
            # through the inspection VPC.
            default_route_table_association="disable",
            default_route_table_propagation="disable",
            dns_support="enable",
            vpn_ecmp_support="enable",
        )

        self.spoke_rt = ec2.CfnTransitGatewayRouteTable(
            self,
            "SpokeRouteTable",
            transit_gateway_id=self.tgw.ref,
            tags=[{"key": "Name", "value": "spokes"}],
        )
        self.firewall_rt = ec2.CfnTransitGatewayRouteTable(
            self,
            "FirewallRouteTable",
            transit_gateway_id=self.tgw.ref,
            tags=[{"key": "Name", "value": "firewall"}],
        )

        self.inspection_vpc, self.inspection_attachment = self._inspection_vpc()
        self.firewall = self._firewall()
        self._route_inspection_vpc()

        self.spoke_vpcs: dict[str, ec2.Vpc] = {}
        spokes = [("shared", config.shared_cidr), *((s.name, s.cidr) for s in config.spokes)]
        for name, cidr in spokes:
            self.spoke_vpcs[name] = self._spoke_vpc(name, cidr)

        # Everything that enters through a spoke attachment is sent to the firewall.
        ec2.CfnTransitGatewayRoute(
            self,
            "SpokeDefaultToInspection",
            transit_gateway_route_table_id=self.spoke_rt.ref,
            destination_cidr_block="0.0.0.0/0",
            transit_gateway_attachment_id=self.inspection_attachment.ref,
        )

        self._outputs()
        if config.onprem_attached:
            self.onprem_rt = self._onprem_route_table()
        if config.onprem_public_ip:
            self.vpn = self._site_to_site_vpn()
        if config.direct_connect:
            self.direct_connect = self._direct_connect()

        self._dns()

    # ------------------------------------------------------------------ VPCs

    def _vpc(self, name: str, cidr: str, subnets: list[ec2.SubnetConfiguration]) -> ec2.Vpc:
        vpc = ec2.Vpc(
            self,
            f"{name.title()}Vpc",
            vpc_name=name,
            ip_addresses=ec2.IpAddresses.cidr(cidr),
            max_azs=2,
            nat_gateways=0,
            subnet_configuration=subnets,
        )
        vpc.add_flow_log(
            "FlowLog",
            destination=ec2.FlowLogDestination.to_cloud_watch_logs(
                logs.LogGroup(
                    self,
                    f"{name.title()}FlowLogs",
                    retention=logs.RetentionDays.ONE_WEEK,
                    removal_policy=RemovalPolicy.DESTROY,
                )
            ),
        )
        # Validate DNSSEC signatures on public answers from the Route 53 Resolver.
        resolver.CfnResolverDNSSECConfig(self, f"{name.title()}DnssecValidation", resource_id=vpc.vpc_id)
        return vpc

    def _attach(self, name: str, vpc: ec2.Vpc, appliance_mode: bool = False) -> ec2.CfnTransitGatewayAttachment:
        return ec2.CfnTransitGatewayAttachment(
            self,
            f"{name.title()}Attachment",
            transit_gateway_id=self.tgw.ref,
            vpc_id=vpc.vpc_id,
            subnet_ids=vpc.select_subnets(subnet_group_name=TGW_SUBNETS).subnet_ids,
            # Appliance mode keeps both directions of a flow on the same firewall
            # endpoint, which stateful inspection needs.
            # `Options` is untyped JSON in the CloudFormation spec, so the typed
            # OptionsProperty renders camelCase keys that CloudFormation rejects.
            options={"ApplianceModeSupport": "enable"} if appliance_mode else None,
            tags=[{"key": "Name", "value": name}],
        )

    def _spoke_vpc(self, name: str, cidr: str) -> ec2.Vpc:
        vpc = self._vpc(
            name,
            cidr,
            [
                ec2.SubnetConfiguration(
                    name=WORKLOAD_SUBNETS, subnet_type=ec2.SubnetType.PRIVATE_ISOLATED, cidr_mask=24
                ),
                ec2.SubnetConfiguration(name=TGW_SUBNETS, subnet_type=ec2.SubnetType.PRIVATE_ISOLATED, cidr_mask=28),
            ],
        )
        attachment = self._attach(name, vpc)

        ec2.CfnTransitGatewayRouteTableAssociation(
            self,
            f"{name.title()}Association",
            transit_gateway_attachment_id=attachment.ref,
            transit_gateway_route_table_id=self.spoke_rt.ref,
        )
        ec2.CfnTransitGatewayRouteTablePropagation(
            self,
            f"{name.title()}Propagation",
            transit_gateway_attachment_id=attachment.ref,
            transit_gateway_route_table_id=self.firewall_rt.ref,
        )

        for i, subnet in enumerate(vpc.select_subnets(subnet_group_name=WORKLOAD_SUBNETS).subnets):
            route = ec2.CfnRoute(
                self,
                f"{name.title()}DefaultRoute{i}",
                route_table_id=subnet.route_table.route_table_id,
                destination_cidr_block="0.0.0.0/0",
                transit_gateway_id=self.tgw.ref,
            )
            route.node.add_dependency(attachment)
        return vpc

    # ------------------------------------------------------------ inspection

    def _inspection_vpc(self) -> tuple[ec2.Vpc, ec2.CfnTransitGatewayAttachment]:
        vpc = self._vpc(
            "inspection",
            self.config.inspection_cidr,
            [
                ec2.SubnetConfiguration(
                    name=FIREWALL_SUBNETS, subnet_type=ec2.SubnetType.PRIVATE_ISOLATED, cidr_mask=28
                ),
                ec2.SubnetConfiguration(name=TGW_SUBNETS, subnet_type=ec2.SubnetType.PRIVATE_ISOLATED, cidr_mask=28),
            ],
        )
        attachment = self._attach("inspection", vpc, appliance_mode=True)
        ec2.CfnTransitGatewayRouteTableAssociation(
            self,
            "InspectionAssociation",
            transit_gateway_attachment_id=attachment.ref,
            transit_gateway_route_table_id=self.firewall_rt.ref,
        )
        return vpc, attachment

    def _firewall(self) -> nfw.CfnFirewall:
        cfg = self.config
        spoke_cidrs = {s.name: s.cidr for s in cfg.spokes}

        rules = nfw.CfnRuleGroup(
            self,
            "SegmentationRules",
            rule_group_name="segmentation",
            type="STATEFUL",
            capacity=100,
            rule_group=nfw.CfnRuleGroup.RuleGroupProperty(
                stateful_rule_options=nfw.CfnRuleGroup.StatefulRuleOptionsProperty(rule_order="STRICT_ORDER"),
                rule_variables=nfw.CfnRuleGroup.RuleVariablesProperty(
                    ip_sets={
                        name: nfw.CfnRuleGroup.IPSetProperty(definition=[cidr])
                        for name, cidr in {
                            "HOME_NET": cfg.cloud_supernet,
                            "ONPREM_NET": cfg.onprem_cidr,
                            "SHARED_NET": cfg.shared_cidr,
                            "PROD_NET": spoke_cidrs["prod"],
                            "DEV_NET": spoke_cidrs["dev"],
                        }.items()
                    }
                ),
                rules_source=nfw.CfnRuleGroup.RulesSourceProperty(rules_string=SURICATA_RULES),
            ),
        )

        policy = nfw.CfnFirewallPolicy(
            self,
            "FirewallPolicy",
            firewall_policy_name="hybrid-inspection",
            firewall_policy=nfw.CfnFirewallPolicy.FirewallPolicyProperty(
                # Send everything to the stateful engine; decisions happen there.
                stateless_default_actions=["aws:forward_to_sfe"],
                stateless_fragment_default_actions=["aws:forward_to_sfe"],
                stateful_engine_options=nfw.CfnFirewallPolicy.StatefulEngineOptionsProperty(rule_order="STRICT_ORDER"),
                # Default deny for anything the rule group doesn't explicitly pass. drop_strict,
                # not drop_established: the latter lets connection-opening packets (SYNs, the
                # first UDP datagram) through, and every rule here is L3/L4 so nothing needs them.
                stateful_default_actions=["aws:drop_strict", "aws:alert_strict"],
                stateful_rule_group_references=[
                    nfw.CfnFirewallPolicy.StatefulRuleGroupReferenceProperty(
                        resource_arn=rules.attr_rule_group_arn, priority=100
                    )
                ],
            ),
        )

        # Lab simplification: one firewall endpoint in the first AZ. Both TGW
        # subnets route to it. Production would put an endpoint in every AZ and
        # route each TGW subnet to the endpoint in its own AZ.
        firewall_subnet = self.inspection_vpc.select_subnets(subnet_group_name=FIREWALL_SUBNETS).subnets[0]
        firewall = nfw.CfnFirewall(
            self,
            "Firewall",
            firewall_name="hybrid-inspection",
            firewall_policy_arn=policy.attr_firewall_policy_arn,
            vpc_id=self.inspection_vpc.vpc_id,
            subnet_mappings=[nfw.CfnFirewall.SubnetMappingProperty(subnet_id=firewall_subnet.subnet_id)],
            delete_protection=False,
        )

        log_configs = []
        for log_type in ("ALERT", "FLOW"):
            group = logs.LogGroup(
                self,
                f"Firewall{log_type.title()}Logs",
                retention=logs.RetentionDays.ONE_WEEK,
                removal_policy=RemovalPolicy.DESTROY,
            )
            log_configs.append(
                nfw.CfnLoggingConfiguration.LogDestinationConfigProperty(
                    log_type=log_type,
                    log_destination_type="CloudWatchLogs",
                    log_destination={"logGroup": group.log_group_name},
                )
            )
        nfw.CfnLoggingConfiguration(
            self,
            "FirewallLogging",
            firewall_arn=firewall.attr_firewall_arn,
            logging_configuration=nfw.CfnLoggingConfiguration.LoggingConfigurationProperty(
                log_destination_configs=log_configs
            ),
        )
        return firewall

    def _route_inspection_vpc(self) -> None:
        # EndpointIds look like ["us-east-1a:vpce-0123..."]; take the vpce id.
        endpoint_id = Fn.select(1, Fn.split(":", Fn.select(0, self.firewall.attr_endpoint_ids)))

        for i, subnet in enumerate(self.inspection_vpc.select_subnets(subnet_group_name=TGW_SUBNETS).subnets):
            ec2.CfnRoute(
                self,
                f"TgwSubnetToFirewall{i}",
                route_table_id=subnet.route_table.route_table_id,
                destination_cidr_block="0.0.0.0/0",
                vpc_endpoint_id=endpoint_id,
            )

        for i, subnet in enumerate(self.inspection_vpc.select_subnets(subnet_group_name=FIREWALL_SUBNETS).subnets):
            for label, cidr in (("Cloud", self.config.cloud_supernet), ("OnPrem", self.config.onprem_cidr)):
                route = ec2.CfnRoute(
                    self,
                    f"Firewall{label}Return{i}",
                    route_table_id=subnet.route_table.route_table_id,
                    destination_cidr_block=cidr,
                    transit_gateway_id=self.tgw.ref,
                )
                route.node.add_dependency(self.inspection_attachment)

    # ------------------------------------------------------------------- VPN

    def _site_to_site_vpn(self) -> ec2.CfnVPNConnection:
        cfg = self.config
        cgw = ec2.CfnCustomerGateway(
            self,
            "OnPremGateway",
            bgp_asn=cfg.onprem_bgp_asn,
            ip_address=cfg.onprem_public_ip,
            type="ipsec.1",
            tags=[{"key": "Name", "value": "on-prem"}],
        )
        vpn = ec2.CfnVPNConnection(
            self,
            "OnPremVpn",
            customer_gateway_id=cgw.ref,
            transit_gateway_id=self.tgw.ref,
            type="ipsec.1",
            static_routes_only=False,  # BGP over both tunnels, ECMP on the TGW side
            vpn_tunnel_options_specifications=[
                ec2.CfnVPNConnection.VpnTunnelOptionsSpecificationProperty(tunnel_inside_cidr=cidr)
                for cidr in cfg.vpn_tunnel_inside_cidrs
            ],
            tags=[{"key": "Name", "value": "on-prem"}],
        )

        attachment_id = self._lookup_attachment("VpnAttachmentLookup", vpn, vpn.ref, "vpn")
        self._attach_onprem("Vpn", attachment_id)

        CfnOutput(
            self,
            "VpnConnectionId",
            value=vpn.ref,
            description="Download the device config for this VPN in the VPC console",
        )
        return vpn

    # ---------------------------------------------------------------- on-prem

    def _onprem_route_table(self) -> ec2.CfnTransitGatewayRouteTable:
        # Its own table: whatever is in the VPN's associated table is advertised to
        # on-prem over BGP, so it holds only the cloud supernet, not 0.0.0.0/0.
        table = ec2.CfnTransitGatewayRouteTable(
            self,
            "OnPremRouteTable",
            transit_gateway_id=self.tgw.ref,
            tags=[{"key": "Name", "value": "on-prem"}],
        )
        ec2.CfnTransitGatewayRoute(
            self,
            "OnPremCloudToInspection",
            transit_gateway_route_table_id=table.ref,
            destination_cidr_block=self.config.cloud_supernet,
            transit_gateway_attachment_id=self.inspection_attachment.ref,
        )
        return table

    def _attach_onprem(self, prefix: str, attachment_id: str) -> None:
        """Associate an on-prem attachment (VPN or DX gateway) with the on-prem table and
        propagate its BGP routes into the firewall table, never into spokes or on-prem."""
        ec2.CfnTransitGatewayRouteTableAssociation(
            self,
            f"{prefix}Association",
            transit_gateway_attachment_id=attachment_id,
            transit_gateway_route_table_id=self.onprem_rt.ref,
        )
        ec2.CfnTransitGatewayRouteTablePropagation(
            self,
            f"{prefix}Propagation",
            transit_gateway_attachment_id=attachment_id,
            transit_gateway_route_table_id=self.firewall_rt.ref,
        )

    def _lookup_attachment(self, construct_id: str, depends_on, resource_id: str, resource_type: str) -> str:
        # CloudFormation doesn't return the TGW attachment a VPN or DX gateway association
        # creates, so look it up to place it in the right route tables.
        call = cr.AwsSdkCall(
            service="EC2",
            action="describeTransitGatewayAttachments",
            parameters={
                "Filters": [
                    {"Name": "resource-id", "Values": [resource_id]},
                    {"Name": "resource-type", "Values": [resource_type]},
                    {"Name": "transit-gateway-id", "Values": [self.tgw.ref]},
                ]
            },
            physical_resource_id=cr.PhysicalResourceId.of(resource_id),
            output_paths=["TransitGatewayAttachments.0.TransitGatewayAttachmentId"],
        )
        lookup = cr.AwsCustomResource(
            self,
            construct_id,
            on_create=call,
            on_update=call,
            policy=cr.AwsCustomResourcePolicy.from_sdk_calls(resources=cr.AwsCustomResourcePolicy.ANY_RESOURCE),
            install_latest_aws_sdk=False,
        )
        lookup.node.add_dependency(depends_on)
        return lookup.get_response_field("TransitGatewayAttachments.0.TransitGatewayAttachmentId")

    # ---------------------------------------------------------- Direct Connect

    def _direct_connect(self) -> DirectConnectAttachment:
        cfg = self.config
        dx = DirectConnectAttachment(
            self, "DirectConnect", tgw=self.tgw, config=cfg.direct_connect, onprem_asn=cfg.onprem_bgp_asn
        )
        attachment_id = self._lookup_attachment(
            "DxAttachmentLookup",
            dx.association,
            dx.gateway.attr_direct_connect_gateway_id,
            "direct-connect-gateway",
        )
        self._attach_onprem("Dx", attachment_id)

        CfnOutput(self, "DxGatewayId", value=dx.gateway.attr_direct_connect_gateway_id)
        CfnOutput(self, "DxGatewayAsn", value=str(cfg.direct_connect.gateway_asn))
        CfnOutput(self, "DxAllowedPrefixes", value=",".join(cfg.direct_connect.allowed_prefixes))
        CfnOutput(self, "DxVifVlan", value=str(cfg.direct_connect.vlan))
        CfnOutput(self, "DxVifAmazonAddress", value=cfg.direct_connect.amazon_address)
        CfnOutput(self, "DxVifCustomerAddress", value=cfg.direct_connect.customer_address)
        if dx.vif:
            CfnOutput(self, "DxTransitVifId", value=dx.vif.attr_virtual_interface_id)
        return dx

    # ---------------------------------------------------------------- outputs

    def _outputs(self) -> None:
        # Literal values the on-prem config generator reads (see onprem_config.py).
        cfg = self.config
        CfnOutput(self, "TgwAsn", value=str(cfg.tgw_asn))
        CfnOutput(self, "OnPremBgpAsn", value=str(cfg.onprem_bgp_asn))
        CfnOutput(self, "OnPremCidr", value=cfg.onprem_cidr)
        CfnOutput(self, "CloudSupernet", value=cfg.cloud_supernet)
        if cfg.onprem_public_ip:
            CfnOutput(self, "VpnTunnelInsideCidrs", value=",".join(cfg.vpn_tunnel_inside_cidrs))

    # ------------------------------------------------------------------- DNS

    def _dns(self) -> None:
        shared = self.spoke_vpcs["shared"]
        zone = r53.PrivateHostedZone(self, "PrivateZone", zone_name=self.config.private_zone, vpc=shared)
        for name, vpc in self.spoke_vpcs.items():
            if name != "shared":
                zone.add_vpc(vpc)

        # On-prem DNS servers forward the private zone to these addresses.
        sg = ec2.SecurityGroup(
            self, "ResolverInboundSg", vpc=shared, description="DNS from on-prem", allow_all_outbound=False
        )
        for proto in (ec2.Port.udp(53), ec2.Port.tcp(53)):
            sg.add_ingress_rule(ec2.Peer.ipv4(self.config.onprem_cidr), proto)

        inbound = resolver.CfnResolverEndpoint(
            self,
            "ResolverInbound",
            name="from-onprem",
            direction="INBOUND",
            security_group_ids=[sg.security_group_id],
            ip_addresses=[
                resolver.CfnResolverEndpoint.IpAddressRequestProperty(subnet_id=s.subnet_id)
                for s in shared.select_subnets(subnet_group_name=WORKLOAD_SUBNETS).subnets
            ],
        )
        CfnOutput(self, "ResolverInboundEndpointId", value=inbound.attr_resolver_endpoint_id)


SURICATA_RULES = """\
drop ip $DEV_NET any -> $PROD_NET any (msg:"dev may not reach prod"; sid:1000003; rev:1;)
pass icmp $ONPREM_NET any -> $HOME_NET any (msg:"on-prem ICMP to cloud"; sid:1000001; rev:1;)
pass icmp $HOME_NET any -> $HOME_NET any (msg:"ICMP between VPCs"; sid:1000002; rev:1;)
pass tcp $ONPREM_NET any -> $PROD_NET [22,443] (flow:to_server; msg:"on-prem to prod SSH/HTTPS"; sid:1000004; rev:1;)
pass tcp $ONPREM_NET any -> $DEV_NET any (flow:to_server; msg:"on-prem to dev"; sid:1000005; rev:1;)
pass tcp $HOME_NET any -> $SHARED_NET [53,443] (flow:to_server; msg:"spokes to shared services"; sid:1000006; rev:1;)
pass udp $HOME_NET any -> $SHARED_NET 53 (msg:"spokes to shared DNS"; sid:1000007; rev:1;)
pass tcp $ONPREM_NET any -> $SHARED_NET 53 (flow:to_server; msg:"on-prem DNS to Resolver inbound"; sid:1000008; rev:1;)
pass udp $ONPREM_NET any -> $SHARED_NET 53 (msg:"on-prem DNS to Resolver inbound"; sid:1000009; rev:1;)
"""
