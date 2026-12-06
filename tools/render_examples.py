"""Regenerate examples/onprem/* from a synthesized stack with Direct Connect and the VPN.

    python -m tools.render_examples

A test fails if the checked-in examples drift from what this produces.
"""

from __future__ import annotations

import dataclasses
from pathlib import Path

import aws_cdk as cdk
from aws_cdk.assertions import Template

from hybrid_network.config import DirectConnectConfig, NetworkConfig
from hybrid_network.network_stack import HybridNetworkStack
from hybrid_network.onprem_config import RENDERERS, OnPremParams, outputs_from_template

EXAMPLES = Path(__file__).resolve().parent.parent / "examples" / "onprem"
FILES = {"frr": "frr.conf", "iosxe": "iosxe.cfg"}
# A placeholder connection id: synth only, nothing is created.
EXAMPLE_CONFIG = dataclasses.replace(
    NetworkConfig(), direct_connect=DirectConnectConfig(connection_id="dxcon-EXAMPLE1")
)


def render() -> dict[str, str]:
    stack = HybridNetworkStack(cdk.App(), "HybridNetwork", config=EXAMPLE_CONFIG)
    params = OnPremParams.from_outputs(outputs_from_template(Template.from_stack(stack).to_json()))
    return {FILES[flavor]: fn(params) for flavor, fn in RENDERERS.items()}


def main() -> None:
    EXAMPLES.mkdir(parents=True, exist_ok=True)
    for name, text in render().items():
        (EXAMPLES / name).write_text(text, encoding="utf-8", newline="\n")
        print(f"wrote {EXAMPLES / name}")


if __name__ == "__main__":
    main()
