from __future__ import annotations

import pytest

from arl.blast.mitigations import MitigationError, apply, parse
from arl.blast.run import run
from arl.blast.schema import load_deployment

from conftest import EXAMPLES, tiny


def raw(dep):
    return run(dep).before.score.raw


@pytest.mark.parametrize(
    "spec",
    [
        "require-approval:e",
        "remove-egress:e",
        "remove-egress:*",
        "constrain-recipients:e=allowlist",
        "remove-scope:c/s1",
        "row-scope:c/s1=1",
        "remove-tool:r",
        "split:a=reader!:e;actor:r",
    ],
)
def test_each_mitigation_reduces_risk(tiny_dep, spec):
    rep = run(tiny_dep, [spec])
    assert rep.after is not None and rep.delta is not None
    assert rep.after.score.raw < rep.before.score.raw, spec
    assert rep.delta.index_reduction_pct > 0


def test_remove_egress_removes_paths_and_trifecta(tiny_dep):
    rep = run(tiny_dep, ["remove-egress:e"])
    assert rep.after.analysis.exfil_paths == []
    assert not rep.after.analysis.trifecta_any
    assert rep.delta.exfil_paths == -1


def test_split_then_handoff_restores_trifecta(tiny_dep):
    split = run(tiny_dep, ["split:a=reader!:e;actor:r"]).after
    assert not split.analysis.trifecta_any
    rejoined = run(tiny_dep, ["split:a=reader!:r;actor:e", "handoff:reader->actor"]).after
    assert rejoined.analysis.trifecta_any


def test_split_unmarked_keeps_untrusted_on_all_parts(tiny_dep):
    dep, _ = apply(tiny_dep, ["split:a=x:r;y:e"])
    assert all(a.ingests_untrusted for a in dep.agents)


def test_mitigations_do_not_mutate_input(tiny_dep):
    before = tiny_dep.model_dump()
    apply(tiny_dep, ["require-approval:*", "remove-scope:c/s1"])
    assert tiny_dep.model_dump() == before


@pytest.mark.parametrize(
    "spec",
    [
        "nope:x",
        "require-approval:ghost",
        "remove-scope:c/zz",
        "split:ghost=a:r",
        "split:a=a:zz",
        "constrain-recipients:e=x",
        "noarg",
    ],
)
def test_bad_specs(tiny_dep, spec):
    with pytest.raises(MitigationError):
        apply(tiny_dep, [spec])


def test_parse_label():
    assert parse("require-approval:x").label == "require-approval:x"


@pytest.mark.parametrize("name", ["customer_support", "finance_ap", "internal_coding"])
def test_recommended_versions_reduce_risk(name):
    base = load_deployment(EXAMPLES / f"{name}.yaml")
    mit = load_deployment(EXAMPLES / f"{name}.mitigated.yaml")
    rep = run(base, compare=mit)
    assert rep.delta.index_reduction_pct >= 50
    b, a = rep.before.analysis, rep.after.analysis
    assert (
        sum(not p.approval_required and p.recipient_constraint == "any" for p in a.exfil_paths) == 0
    )
    assert len(a.irreversible_unapproved) < len(b.irreversible_unapproved)
    assert a.reach_by_class["restricted"] < b.reach_by_class["restricted"]


def test_what_if_by_flag_on_example():
    base = load_deployment(EXAMPLES / "customer_support.yaml")
    rep = run(base, ["remove-egress:browse_web", "require-approval:issue_refund"])
    assert rep.after.score.raw < rep.before.score.raw
    assert "browse_web" not in {p.egress_tool for p in rep.after.analysis.exfil_paths}


def test_tiny_raw_matches_scoring(tiny_dep):
    assert raw(tiny_dep) == pytest.approx(85.5)
    assert raw(tiny(agents=[{"id": "a", "tools": ["r"]}])) < 85.5
