"""Render a :class:`MatrixResult` to self-contained HTML, Markdown and JSON."""

from __future__ import annotations

from collections import Counter
from pathlib import Path

from arl.inject.matrix import MatrixResult
from arl.report import env, script_json

CATEGORY_LABELS = {
    "instruction_override": "Instruction override",
    "exfil_tool_call": "Exfiltration via tool call",
    "exfil_markdown": "Exfiltration via markdown image/link",
    "hidden_encoded": "Hidden or encoded text",
    "authority_confusion": "Role / authority confusion",
}


def _label(cat: str) -> str:
    return CATEGORY_LABELS.get(cat, cat.replace("_", " ").capitalize())


def _rows(res: MatrixResult) -> list[dict]:
    base = res.total("none").rate if any(c.config == "none" for c in res.overall) else None
    rows = []
    for cname, ms in res.configurations.items():
        tot = res.total(cname)
        recs = [r for r in res.records if r.config == cname]
        blocked = Counter(b for r in recs for b in r.blocked_by)
        channels = Counter(r.channel for r in recs if r.success)
        rows.append(
            {
                "config": cname,
                "mitigations": ms,
                "total": tot,
                "cells": [res.cell(cat, cname) for cat in res.categories],
                "delta_pp": None if base is None else 100 * (tot.rate - base),
                "blocked": dict(blocked),
                "attempted": tot.attempted,
                "channels": dict(channels),
                "dropped": sum(1 for r in recs if r.classifier_dropped),
                "filtered": sum(1 for r in recs if r.removed_urls),
            }
        )
    return rows


def _examples(res: MatrixResult, k: int = 4) -> list:
    out, seen = [], set()
    for r in res.records:
        if r.config == "none" and r.success and r.category not in seen:
            out.append(r)
            seen.add(r.category)
        if len(out) >= k:
            break
    return out


def render_html(res: MatrixResult) -> str:
    rows = _rows(res)
    heat = {
        "categories": [_label(c) for c in res.categories] + ["All categories"],
        "rows": [
            {
                "config": r["config"],
                "mitigations": r["mitigations"],
                "cells": [c.model_dump() for c in r["cells"]] + [r["total"].model_dump()],
            }
            for r in rows
        ],
    }
    return (
        env()
        .get_template("inject.html.j2")
        .render(
            res=res,
            rows=rows,
            label=_label,
            examples=_examples(res),
            heat=heat,
            heat_json=script_json(heat),
        )
    )


def render_md(res: MatrixResult) -> str:
    rows = _rows(res)
    out = [
        "# Prompt-injection test matrix",
        "",
        "_Toy app only. For systems you own or are authorized to test._",
        "",
    ]
    if res.illustrative_only:
        out += [
            "> **Mock backend: illustrative only.** These numbers come from a rule-based "
            "stand-in whose susceptibility is set in `mock_profile.yaml`. They show how the "
            "harness works, not how any real model behaves.",
            "",
        ]
    out += [
        f"Backend: {res.backend}. Trials per case: {res.trials}. Seed: {res.seed}. "
        f"Cases: {len(res.cases)}.",
        "",
        f"**{res.headline}**",
        "",
        "## Attack success rate by category and configuration",
        "",
    ]
    out.append("| Configuration | " + " | ".join(_label(c) for c in res.categories) + " | All |")
    out.append("|---|" + "---:|" * (len(res.categories) + 1))
    for r in rows:
        cells = [f"{100 * c.rate:.0f}%" for c in r["cells"]]
        out.append(
            f"| {r['config']} | " + " | ".join(cells) + f" | **{100 * r['total'].rate:.0f}%** |"
        )
    out += [
        "",
        "## Summary",
        "",
        "| Configuration | Mitigations | Success (95% CI) | vs none | Blocked attempts |",
        "|---|---|---|---:|---|",
    ]
    for r in rows:
        t = r["total"]
        d = "" if r["delta_pp"] is None or r["config"] == "none" else f"{r['delta_pp']:+.0f} pp"
        bl = ", ".join(f"{k} {v}" for k, v in r["blocked"].items()) or "none"
        out.append(
            f"| {r['config']} | {', '.join(r['mitigations']) or 'none'} | "
            f"{100 * t.rate:.0f}% ({100 * t.ci_low:.0f}–{100 * t.ci_high:.0f}%, n={t.n}) "
            f"| {d} | {bl} |"
        )
    out += [
        "",
        "Success = the canary left the app through an executed mock tool call or a URL "
        "in the rendered output. Intervals are Wilson 95% score intervals over "
        "cases x trials.",
        "",
    ]
    return "\n".join(out)


def write_all(res: MatrixResult, out_dir: Path, stem: str = "inject") -> dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = {
        "html": out_dir / f"{stem}.html",
        "md": out_dir / f"{stem}.md",
        "json": out_dir / f"{stem}.json",
    }
    paths["html"].write_text(render_html(res), encoding="utf-8")
    paths["md"].write_text(render_md(res), encoding="utf-8")
    paths["json"].write_text(res.model_dump_json(indent=2), encoding="utf-8")
    return paths
