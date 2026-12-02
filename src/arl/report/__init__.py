"""Shared report plumbing: Jinja environment, safe JSON embedding, banner text."""

from __future__ import annotations

import json
from importlib import resources
from typing import Any

from jinja2 import ChoiceLoader, Environment, PackageLoader, select_autoescape

from arl import __version__
from arl.banner import SCOPE_NOTICE


def env() -> Environment:
    e = Environment(
        loader=ChoiceLoader(
            [
                PackageLoader("arl.report", "templates"),
                PackageLoader("arl.blast", "templates"),
                PackageLoader("arl.inject", "templates"),
            ]
        ),
        autoescape=select_autoescape(["html", "j2"]),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    e.globals.update(arl_version=__version__, scope_notice=SCOPE_NOTICE)
    e.filters["thousands"] = lambda n: f"{n:,}"
    return e


def script_json(obj: Any) -> str:
    """JSON safe to place inside a <script> element."""
    s = json.dumps(obj, separators=(",", ":"), default=str)
    return s.replace("</", "<\\/").replace("<!--", "<\\!--")


def vendor_js(package: str, name: str) -> str:
    js = resources.files(package).joinpath("assets/vendor", name).read_text(encoding="utf-8")
    if "</script" in js.lower():
        raise RuntimeError(f"{name} contains a closing script tag; cannot inline safely")
    return js
