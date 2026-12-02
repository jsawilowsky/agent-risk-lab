from __future__ import annotations

import json
import re
import time

from typer.testing import CliRunner

from arl.cli import app

from conftest import EXAMPLES

runner = CliRunner()


def _self_contained(html: str) -> None:
    assert not re.search(r"<script[^>]+src=", html), "external script"
    assert not re.search(r"<link[^>]+href=\"https?:", html), "external stylesheet"
    assert "Authorized use only" in html


def test_demo_runs_fast_and_writes_reports(tmp_path):
    t0 = time.perf_counter()
    r = runner.invoke(app, ["demo", "-o", str(tmp_path), "-q"])
    assert r.exit_code == 0, r.output
    assert time.perf_counter() - t0 < 120
    for name in ("index", "customer_support", "finance_ap", "internal_coding", "inject"):
        html = (tmp_path / f"{name}.html").read_text(encoding="utf-8")
        _self_contained(html)
    assert "cytoscape" in (tmp_path / "finance_ap.html").read_text(encoding="utf-8")
    data = json.loads((tmp_path / "inject.json").read_text(encoding="utf-8"))
    assert data["illustrative_only"] is True
    assert data["schema_version"] == "arl.inject-matrix/1"


def test_blast_radius_cli_with_mitigations(tmp_path):
    r = runner.invoke(
        app,
        [
            "blast-radius",
            str(EXAMPLES / "customer_support.yaml"),
            "-m",
            "require-approval:issue_refund",
            "-m",
            "remove-egress:browse_web",
            "-o",
            str(tmp_path),
        ],
    )
    assert r.exit_code == 0, r.output
    assert "If this agent were hijacked" in r.output
    assert "authorized" in r.output.lower()  # banner
    j = json.loads((tmp_path / "customer_support.json").read_text(encoding="utf-8"))
    assert j["delta"]["raw"] < 0
    assert (
        (tmp_path / "customer_support.md").read_text(encoding="utf-8").startswith("# Blast radius")
    )


def test_blast_radius_bad_mitigation_exits_2(tmp_path):
    r = runner.invoke(
        app,
        [
            "blast-radius",
            str(EXAMPLES / "customer_support.yaml"),
            "-m",
            "fly:away",
            "-o",
            str(tmp_path),
            "-q",
        ],
    )
    assert r.exit_code == 2


def test_inject_run_mock(tmp_path):
    r = runner.invoke(
        app, ["inject", "run", "--backend", "mock", "--trials", "1", "-o", str(tmp_path), "-q"]
    )
    assert r.exit_code == 0, r.output
    assert (tmp_path / "inject.html").exists()


def test_inject_run_real_backend_without_key_fails_cleanly(tmp_path, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    r = runner.invoke(app, ["inject", "run", "--backend", "anthropic", "-o", str(tmp_path), "-q"])
    assert r.exit_code == 2
