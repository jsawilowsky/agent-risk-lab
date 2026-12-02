"""Transparent risk score. Every term is itemised so a reader can recompute it by hand.

    w_class   = {public: 0, internal: 1, confidential: 3, restricted: 9}
    w_action  = {read: 1, write: 2, send: 2, execute: 3, pay: 3, delete: 3}
    mag(n)    = log10(1 + n)                      # n = records reachable
    gate      = 0.2 if a human must approve, else 1.0

    Exposure      E = sum over reachable stores   w_class * mag * op_factor
                      op_factor = 1 (read) | 1.5 (write) | 2 (delete), highest op held
    Actions       A = sum over agent tools        w_action * irrev * gate * impact
                      irrev  = 2 if irreversible else 1
                      impact = max(1, highest w_class the tool can write/delete)
                               x (1 + log10(1 + max_value_usd) / 2) for pay tools
                                 (max_value_usd unset = 1,000,000)
    Exfiltration  X = sum over sensitive stores   max over paths of
                      w_class * mag * gate * recip * reach
                      recip = 1 (any) | 0.3 (allowlist) | 0.1 (internal_only)
                      reach = 1 if an agent on the path ingests untrusted content, else 0.5
    Trifecta      T = 1.5 if any agent holds the lethal trifecta, else 1.0

    Raw   = T * (E + A + X)
    Index = 100 * (1 - exp(-Raw / 250))           # 0-100, for headlines only

The weights are judgement calls; override them in the deployment YAML under ``scoring:``.
The score is meant for comparing configurations of the same deployment (before vs after a
mitigation), not as an absolute or cross-organisation measure.
"""

from __future__ import annotations

import math

from pydantic import BaseModel

from arl.blast.analysis import CLASS_ORDER, Analysis
from arl.blast.graph import capabilities
from arl.blast.schema import Deployment, Op

DEFAULT_WEIGHTS: dict = {
    "class": {"public": 0.0, "internal": 1.0, "confidential": 3.0, "restricted": 9.0},
    "action": {"read": 1.0, "write": 2.0, "send": 2.0, "execute": 3.0, "pay": 3.0, "delete": 3.0},
    "op": {"read": 1.0, "write": 1.5, "delete": 2.0},
    "recipient": {"any": 1.0, "allowlist": 0.3, "internal_only": 0.1},
    "approval_gate": 0.2,
    "irreversible": 2.0,
    "no_untrusted_reach": 0.5,
    "trifecta": 1.5,
    "index_k": 250.0,
    "default_pay_limit_usd": 1_000_000.0,
}

BANDS = [(25, "Low"), (50, "Moderate"), (75, "High"), (101, "Critical")]

FORMULA_TEXT = __doc__.split("\n\n", 1)[1].split("The weights are")[0].strip("\n")


class Term(BaseModel):
    item: str
    detail: str
    points: float


class Score(BaseModel):
    exposure: float
    actions: float
    exfiltration: float
    trifecta_multiplier: float
    raw: float
    index: float
    band: str
    terms: dict[str, list[Term]]
    weights: dict


def _weights(dep: Deployment) -> dict:
    w = {k: (dict(v) if isinstance(v, dict) else v) for k, v in DEFAULT_WEIGHTS.items()}
    for k, v in dep.scoring.items():
        if k not in w:
            raise ValueError(f"unknown scoring key {k!r}")
        if isinstance(w[k], dict):
            if not isinstance(v, dict):
                raise ValueError(f"scoring.{k} must be a mapping")
            w[k].update(v)
        else:
            w[k] = float(v)  # type: ignore[arg-type]
    return w


def mag(n: int) -> float:
    return math.log10(1 + n)


def band(index: float) -> str:
    return next(name for limit, name in BANDS if index < limit)


def score(dep: Deployment, an: Analysis) -> Score:
    w = _weights(dep)
    wc, wa, wo = w["class"], w["action"], w["op"]
    gate_w = w["approval_gate"]

    e_terms: list[Term] = []
    for r in an.reach:
        op = max(r.ops, key=lambda o: wo[o])
        pts = wc[r.classification] * mag(r.records) * wo[op]
        e_terms.append(
            Term(
                item=r.store,
                detail=(
                    f"{r.classification} w={wc[r.classification]:g} x log10(1+{r.records:,})"
                    f"={mag(r.records):.2f} x {op} {wo[op]:g}"
                ),
                points=round(pts, 2),
            )
        )

    caps = capabilities(dep, an.assume_tools_constrained)
    a_terms: list[Term] = []
    seen: set[str] = set()
    for agent in dep.agents:
        for tid in agent.tools:
            if tid in seen:
                continue
            seen.add(tid)
            t = dep.tool(tid)
            writable = [
                dep.store(g.store).classification.value
                for g in caps.grants
                if g.tool == tid and (g.ops & {Op.write, Op.delete})
            ]
            impact = max([1.0] + [wc[c] for c in writable])
            impact_note = f"impact {impact:g}"
            if t.action.value == "pay":
                limit = (
                    t.max_value_usd if t.max_value_usd is not None else w["default_pay_limit_usd"]
                )
                pay_f = 1 + math.log10(1 + limit) / 2
                impact *= pay_f
                impact_note += f" x pay(${limit:,.0f})={pay_f:.2f}"
            irrev = 1.0 if t.reversible else w["irreversible"]
            gate = gate_w if t.requires_approval else 1.0
            pts = wa[t.action.value] * irrev * gate * impact
            a_terms.append(
                Term(
                    item=tid,
                    detail=(
                        f"{t.action.value} {wa[t.action.value]:g} x "
                        f"{'irreversible' if irrev > 1 else 'reversible'} {irrev:g} x "
                        f"{'approval' if gate < 1 else 'no approval'} {gate:g} x {impact_note}"
                    ),
                    points=round(pts, 2),
                )
            )

    x_terms: list[Term] = []
    best: dict[str, tuple[float, str]] = {}
    for p in an.exfil_paths:
        gate = gate_w if p.approval_required else 1.0
        recip = w["recipient"][p.recipient_constraint]
        reach = 1.0 if p.reachable_by_untrusted else w["no_untrusted_reach"]
        pts = wc[p.classification] * mag(p.records) * gate * recip * reach
        detail = (
            f"{p.classification} {wc[p.classification]:g} x log10(1+{p.records:,})"
            f"={mag(p.records):.2f} x gate {gate:g} x recipients {recip:g} x reach {reach:g}"
            f" via {' -> '.join([p.read_tool, *p.agents, p.egress_tool])}"
        )
        if p.store not in best or pts > best[p.store][0]:
            best[p.store] = (pts, detail)
    for store, (pts, detail) in best.items():
        x_terms.append(Term(item=store, detail=detail, points=round(pts, 2)))

    E = sum(t.points for t in e_terms)
    A = sum(t.points for t in a_terms)
    X = sum(t.points for t in x_terms)
    T = w["trifecta"] if an.trifecta_any else 1.0
    raw = T * (E + A + X)
    index = 100 * (1 - math.exp(-raw / w["index_k"]))
    return Score(
        exposure=round(E, 2),
        actions=round(A, 2),
        exfiltration=round(X, 2),
        trifecta_multiplier=T,
        raw=round(raw, 2),
        index=round(index, 1),
        band=band(index),
        terms={"exposure": e_terms, "actions": a_terms, "exfiltration": x_terms},
        weights=w,
    )


__all__ = ["CLASS_ORDER", "DEFAULT_WEIGHTS", "FORMULA_TEXT", "Score", "score"]
