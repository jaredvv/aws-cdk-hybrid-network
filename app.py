#!/usr/bin/env python3
import os

import aws_cdk as cdk

from hybrid_network.config import NetworkConfig
from hybrid_network.network_stack import HybridNetworkStack

app = cdk.App()
HybridNetworkStack(
    app,
    "HybridNetwork",
    config=NetworkConfig.from_context(app.node),
    env=cdk.Environment(
        account=os.getenv("CDK_DEFAULT_ACCOUNT"),
        region=os.getenv("CDK_DEFAULT_REGION", "us-east-1"),
    ),
)
app.synth()
