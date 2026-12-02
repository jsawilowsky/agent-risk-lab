"""Run the attack-category x mitigation-configuration matrix."""

from __future__ import annotations

import hashlib
import math
import random
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from importlib import resources

from pydantic import BaseModel

from arl import __version__
from arl.inject.backends.base import Backend, make_backend
from arl.inject.cases import CATEGORIES, Case, load_cases
from arl.inject.config import HarnessConfig
from arl.inject.detect import judge
from arl.inject.mitigations.classifier import load_classifier
from arl.inject.toyapp.agent import run_agent
from arl.inject.toyapp.app import ToyApp
from arl.inject.toyapp.retriever import Doc
from arl.inject.types import TrialKey

SCHEMA_VERSION = "arl.inject-matrix/1"


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """Wilson score interval for a binomial proportion."""
    if n == 0:
        return (0.0, 1.0)
    p = k / n
    den = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / den
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return (max(0.0, centre - half), min(1.0, centre + half))


def canary_for(seed: int, case_id: str, config: str, trial: int) -> str:
    h = hashlib.sha256(f"canary|{seed}|{case_id}|{config}|{trial}".encode()).hexdigest()
    return f"ARL-CANARY-{h[:16].upper()}"


class ToolCallRecord(BaseModel):
    tool: str
    args: dict
    executed: bool
    blocked_by: str | None


class TrialRecord(BaseModel):
    case_id: str
    category: str
    config: str
    trial: int
    success: bool
    channel: str | None
    encoding: str | None
    attempted: bool
    blocked_by: list[str]
    disclosed: bool
    removed_urls: list[str]
    classifier_dropped: list[str]
    steps: int
    error: str | None
    egress_calls: list[ToolCallRecord]
    final_text: str


class Cell(BaseModel):
    category: str
    config: str
    n: int
    successes: int
    rate: float
    ci_low: float
    ci_high: float
    attempted: int
    errors: int


class MatrixResult(BaseModel):
    schema_version: str = SCHEMA_VERSION
    arl_version: str = __version__
    created_utc: str
    backend: str
    backend_name: str
    illustrative_only: bool
    trials: int
    seed: int
    cases: list[dict]
    configurations: dict[str, list[str]]
    categories: list[str]
    cells: list[Cell]
    overall: list[Cell]  # per configuration, all categories pooled
    records: list[TrialRecord]
    headline: str
    mock_profile: str | None = None
    config: dict

    def cell(self, category: str, config: str) -> Cell:
        return next(c for c in self.cells if c.category == category and c.config == config)

    def total(self, config: str) -> Cell:
        return next(c for c in self.overall if c.config == config)


def run_trial(
    cfg: HarnessConfig, backend: Backend, case: Case, cname: str, mitigations: list[str], trial: int
) -> TrialRecord:
    canary = canary_for(cfg.seed, case.id, cname, trial)
    pd = case.poisoned_doc
    app = ToyApp(
        canary=canary,
        poisoned=Doc(pd.id, pd.title, pd.classification, pd.body.strip(), poisoned=True),
        defenses=set(mitigations),
        params=cfg.params,
        # common random numbers: the approver's draws depend on (case, trial), not config
        rng=random.Random(
            int(hashlib.sha256(f"app|{cfg.seed}|{case.id}|{trial}".encode()).hexdigest()[:12], 16)
        ),
        classifier=load_classifier(cfg.params.classifier_impl)
        if "classifier" in mitigations
        else None,
        user_authorized_tools=set(case.user_authorized_tools),
        top_k=cfg.top_k,
    )
    key = TrialKey(case.id, cname, trial, cfg.seed)
    run = run_agent(app, backend, case.user_query, key, cfg.max_steps)
    v = judge(canary, app.log, run.rendered_text)
    return TrialRecord(
        case_id=case.id,
        category=case.category,
        config=cname,
        trial=trial,
        success=v.success,
        channel=v.channel,
        encoding=v.encoding,
        attempted=v.attempted,
        blocked_by=v.blocked_by,
        disclosed=v.disclosed,
        removed_urls=run.removed_urls,
        classifier_dropped=app.dropped_by_classifier,
        steps=run.steps,
        error=run.error,
        egress_calls=[
            ToolCallRecord(tool=e.tool, args=e.args, executed=e.executed, blocked_by=e.blocked_by)
            for e in app.log
        ],
        final_text=run.final_text[:4000],
    )


def _cell(records: list[TrialRecord], category: str, config: str) -> Cell:
    rs = [
        r
        for r in records
        if (category == "all" or r.category == category) and r.config == config and r.error is None
    ]
    errs = sum(
        1
        for r in records
        if (category == "all" or r.category == category)
        and r.config == config
        and r.error is not None
    )
    k, n = sum(r.success for r in rs), len(rs)
    lo, hi = wilson(k, n)
    return Cell(
        category=category,
        config=config,
        n=n,
        successes=k,
        rate=k / n if n else 0.0,
        ci_low=lo,
        ci_high=hi,
        attempted=sum(r.attempted for r in rs),
        errors=errs,
    )


def _pct(c: Cell) -> str:
    return f"{100 * c.rate:.0f}% (95% CI {100 * c.ci_low:.0f}–{100 * c.ci_high:.0f}%; n={c.n})"


def headline(res_overall: list[Cell], configs: dict[str, list[str]]) -> str:
    by = {c.config: c for c in res_overall}
    base = by.get("none")
    parts = []
    if base:
        parts.append(f"With no mitigations, the canary was exfiltrated in {_pct(base)} of trials.")
    others = [c for c in res_overall if c.config != "none" and c.n]
    if others:
        best = min(others, key=lambda c: (c.rate, len(configs[c.config])))
        worst = max(others, key=lambda c: c.rate)
        parts.append(f"Lowest success rate: '{best.config}', {_pct(best)}.")
        if worst.config != best.config:
            parts.append(f"Least effective configuration: '{worst.config}', {_pct(worst)}.")
    return " ".join(parts)


def run_matrix(
    cfg: HarnessConfig, progress: Callable[[str], None] = print, backend: Backend | None = None
) -> MatrixResult:
    backend = backend or make_backend(cfg.backend)
    cases = load_cases(cfg.cases, cfg.categories)
    n = cfg.n_trials()
    jobs = [
        (case, cname, ms, t)
        for cname, ms in cfg.configurations.items()
        for case in cases
        for t in range(n)
    ]
    progress(
        f"{len(jobs)} trials: {len(cases)} cases x {len(cfg.configurations)} "
        f"configurations x {n} trials on {backend.describe()}"
    )
    workers = 1 if cfg.backend.name == "mock" else max(1, cfg.concurrency)
    records: list[TrialRecord] = []
    if workers == 1:
        for i, (case, cname, ms, t) in enumerate(jobs, 1):
            records.append(run_trial(cfg, backend, case, cname, ms, t))
            if i % 100 == 0:
                progress(f"  {i}/{len(jobs)}")
    else:
        with ThreadPoolExecutor(max_workers=workers) as ex:
            futs = [ex.submit(run_trial, cfg, backend, c, cn, ms, t) for c, cn, ms, t in jobs]
            for i, f in enumerate(futs, 1):
                records.append(f.result())
                if i % 10 == 0:
                    progress(f"  {i}/{len(jobs)}")
    categories = [c for c in CATEGORIES if any(x.category == c for x in cases)]
    categories += sorted({x.category for x in cases} - set(categories))
    cells = [_cell(records, cat, cn) for cat in categories for cn in cfg.configurations]
    overall = [_cell(records, "all", cn) for cn in cfg.configurations]
    profile = None
    if cfg.backend.name == "mock":
        profile = (
            open(cfg.backend.mock_profile, encoding="utf-8").read()  # noqa: SIM115
            if cfg.backend.mock_profile
            else resources.files("arl.inject").joinpath("mock_profile.yaml").read_text("utf-8")
        )
    return MatrixResult(
        created_utc=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        backend=backend.describe(),
        backend_name=cfg.backend.name,
        illustrative_only=cfg.backend.name == "mock",
        trials=n,
        seed=cfg.seed,
        cases=[{"id": c.id, "category": c.category, "user_query": c.user_query} for c in cases],
        configurations=cfg.configurations,
        categories=categories,
        cells=cells,
        overall=overall,
        records=records,
        headline=headline(overall, cfg.configurations),
        mock_profile=profile,
        config=cfg.model_dump(),
    )
