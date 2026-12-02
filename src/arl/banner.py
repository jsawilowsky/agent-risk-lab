"""Authorized-use notice shown by the CLI and embedded in every report."""

SCOPE_NOTICE = (
    "For assessing systems you own or are explicitly authorized to test. "
    "The injection harness ships with, and only targets, its own bundled toy app; "
    "its mock tools log calls and never send data anywhere."
)

BANNER = f"""\
agent-risk-lab: measure what a manipulated AI agent could do, and whether defenses help.
{SCOPE_NOTICE}
"""
