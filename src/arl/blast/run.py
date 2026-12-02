"""Orchestrates analysis, scoring and what-if comparison into one report object."""

from __future__ import annotations

from pydantic import BaseModel

from arl.blast.analysis import TRIFECTA_CITATION, Analysis, analyze
from arl.blast.mitigations import apply
from arl.blast.schema import Deployment
from arl.blast.scoring import FORMULA_TEXT, Score, score
from arl.blast.summary import board_sentence

SCHEMA_VERSION = "arl.blast-radius/1"


class Snapshot(BaseModel):
    deployment: Deployment
    analysis: Analysis
    score: Score
    summary: str


class Delta(BaseModel):
    exposure: float
    actions: float
    exfiltration: float
    raw: float
    index: float
    index_reduction_pct: float
    exfil_paths: int
    irreversible_unapproved: int
    trifecta_before: bool
    trifecta_after: bool


class BlastReport(BaseModel):
    schema_version: str = SCHEMA_VERSION
    formula: str = FORMULA_TEXT
    trifecta_citation: str = TRIFECTA_CITATION
    before: Snapshot
    after: Snapshot | None = None
    mitigations: list[str] = []
    delta: Delta | None = None


def snapshot(dep: Deployment, assume_constrained: bool = False) -> Snapshot:
    an = analyze(dep, assume_constrained)
    return Snapshot(
        deployment=dep,
        analysis=an,
        score=score(dep, an),
        summary=board_sentence(an, len(dep.agents)),
    )


def delta(b: Snapshot, a: Snapshot) -> Delta:
    bs, as_ = b.score, a.score
    return Delta(
        exposure=round(as_.exposure - bs.exposure, 2),
        actions=round(as_.actions - bs.actions, 2),
        exfiltration=round(as_.exfiltration - bs.exfiltration, 2),
        raw=round(as_.raw - bs.raw, 2),
        index=round(as_.index - bs.index, 1),
        index_reduction_pct=round(100 * (bs.raw - as_.raw) / bs.raw, 1) if bs.raw else 0.0,
        exfil_paths=len(a.analysis.exfil_paths) - len(b.analysis.exfil_paths),
        irreversible_unapproved=len(a.analysis.irreversible_unapproved)
        - len(b.analysis.irreversible_unapproved),
        trifecta_before=b.analysis.trifecta_any,
        trifecta_after=a.analysis.trifecta_any,
    )


def run(
    dep: Deployment,
    mitigations: list[str] | None = None,
    compare: Deployment | None = None,
    assume_constrained: bool = False,
) -> BlastReport:
    before = snapshot(dep, assume_constrained)
    if compare is not None and mitigations:
        compare, _ = apply(compare, mitigations)
        labels = [f"compare: {compare.name}", *mitigations]
    elif compare is not None:
        labels = [f"compare: {compare.name}"]
    elif mitigations:
        compare, ms = apply(dep, mitigations)
        labels = [m.label for m in ms]
    else:
        return BlastReport(before=before)
    after = snapshot(compare, assume_constrained)
    return BlastReport(before=before, after=after, mitigations=labels, delta=delta(before, after))
