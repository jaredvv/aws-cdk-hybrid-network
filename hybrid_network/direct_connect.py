"""Direct Connect gateway, TGW association and optional transit VIF.

    on-prem router ──transit VIF (BGP, VLAN)──> DX gateway ──association──> Transit Gateway

What each side learns:

* AWS -> on-prem: the association's *allowed prefixes*, originated from the DX gateway
  ASN. The TGW route table contents are not advertised over DX (unlike a VPN attachment,
  which advertises its associated table).
* on-prem -> AWS: whatever on-prem advertises on the VIF, propagated into the TGW route
  tables the DX gateway attachment propagates to.
"""

from __future__ import annotations

from aws_cdk import aws_directconnect as dx
from aws_cdk import aws_ec2 as ec2
from constructs import Construct

from .config import DirectConnectConfig


class DirectConnectAttachment(Construct):
    def __init__(
        self,
        scope: Construct,
        construct_id: str,
        *,
        tgw: ec2.CfnTransitGateway,
        config: DirectConnectConfig,
        onprem_asn: int,
    ) -> None:
        super().__init__(scope, construct_id)
        self.config = config

        self.gateway = dx.CfnDirectConnectGateway(
            self,
            "Gateway",
            direct_connect_gateway_name="hybrid-dx",
            amazon_side_asn=str(config.gateway_asn),
        )
        self.association = dx.CfnDirectConnectGatewayAssociation(
            self,
            "TgwAssociation",
            direct_connect_gateway_id=self.gateway.attr_direct_connect_gateway_id,
            associated_gateway_id=tgw.ref,
            allowed_prefixes_to_direct_connect_gateway=list(config.allowed_prefixes),
        )

        self.vif: dx.CfnTransitVirtualInterface | None = None
        if config.connection_id:
            self.vif = dx.CfnTransitVirtualInterface(
                self,
                "TransitVif",
                virtual_interface_name="hybrid-dx-transit",
                connection_id=config.connection_id,
                direct_connect_gateway_id=self.gateway.attr_direct_connect_gateway_id,
                vlan=config.vlan,
                mtu=config.mtu,
                bgp_peers=[
                    dx.CfnTransitVirtualInterface.BgpPeerProperty(
                        address_family="ipv4",
                        asn=str(onprem_asn),
                        amazon_address=config.amazon_address,
                        customer_address=config.customer_address,
                    )
                ],
            )
