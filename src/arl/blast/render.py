"""Render a :class:`BlastReport` to self-contained HTML, Markdown and JSON."""

from __future__ import annotations

from itertools import pairwise
from pathlib import Path

from arl.blast.analysis import CLASS_ORDER
from arl.blast.graph import EXTERNAL, build_capability_graph, nid
from arl.blast.run import BlastReport, Snapshot
from arl.blast.summary import human
from arl.report import env, script_json, vendor_js

COL = {"source": 0, "agent": 1, "tool": 2, "credential": 3, "external": 3, "store": 4}
X_GAP, Y_GAP = 210, 64


def _path_edges(nodes: list[str]) -> set[tuple[str, str]]:
    """Capability-graph edges along an exfil path (see analysis.ExfilPath.nodes)."""
    store, _system, cred, read_tool, *rest = nodes
    agents = [n for n in rest if n.startswith("agent:")]
    egress_tool = rest[len(agents)]
    edges = {
        (agents[0], read_tool),
        (read_tool, cred),
        (cred, store),
        (egress_tool, EXTERNAL),
        (agents[-1], egress_tool),
    }
    edges |= set(pairwise(agents))
    return edges


def graph_elements(snap: Snapshot) -> dict:
    dep, an = snap.deployment, snap.analysis
    g = build_capability_graph(dep, an.assume_tools_constrained)
    used_tools = {t for a in dep.agents for t in a.tools}
    reached_stores = {r.store for r in an.reach}
    lethal = {t.agent for t in an.trifecta if t.lethal}
    irr_tools = {i.tool for i in an.irreversible_unapproved}

    worst_nodes: set[str] = set()
    worst_edges: set[tuple[str, str]] = set()
    other_edges: set[tuple[str, str]] = set()
    for i, p in enumerate(an.exfil_paths):
        es = _path_edges(p.nodes)
        if i == 0:
            worst_nodes |= {n for n in p.nodes if not n.startswith("system:")}
            worst_edges |= es
        else:
            other_edges |= es

    # columns, keeping stores grouped by system
    cols: dict[int, list[str]] = {c: [] for c in range(5)}
    for n, d in g.nodes(data=True):
        k = d["kind"]
        if k == "system":
            continue
        if k == "tool" and n.split(":", 1)[1] not in used_tools:
            continue
        cols[COL[k]].append(n)
    cols[4].sort(key=lambda n: (g.nodes[n]["system"], n))
    # egress tools at the bottom of the tool column, next to the external sink
    cols[2].sort(key=lambda n: bool(g.nodes[n]["egress"]))
    cols[3].sort(key=lambda n: g.nodes[n]["kind"] == "external")

    els: list[dict] = []
    pos: dict[str, tuple[float, float]] = {}
    for c, ns in cols.items():
        y = 0.0
        prev_sys = None
        for n in ns:
            if c == 4:
                sysm = g.nodes[n]["system"]
                if prev_sys is not None and sysm != prev_sys:
                    y += Y_GAP * 0.9
                prev_sys = sysm
            pos[n] = (c * X_GAP, y)
            y += Y_GAP
    # vertically centre each column
    heights = {c: (max((pos[n][1] for n in ns), default=0)) for c, ns in cols.items()}
    tallest = max(heights.values()) if heights else 0
    for c, ns in cols.items():
        off = (tallest - heights[c]) / 2
        for n in ns:
            pos[n] = (pos[n][0], pos[n][1] + off)

    shown = set(pos)
    for sysm in dep.systems:
        sid = nid("system", sysm.id)
        if any(g.nodes[n].get("system") == sysm.id and n.startswith("store:") for n in shown):
            els.append(
                {
                    "data": {
                        "id": sid,
                        "label": sysm.id + (" (external)" if sysm.external else ""),
                        "kind": "system",
                    },
                    "classes": "system",
                }
            )
    for n in shown:
        d = dict(g.nodes[n])
        data: dict = {"id": n, "label": d["label"], "kind": d["kind"]}
        classes: list[str] = [d["kind"]]
        if d["kind"] == "store":
            data["parent"] = nid("system", d["system"])
            data["label"] = f"{d['label']}\n{human(d['records'])} {d['classification']}"
            data["info"] = {
                "classification": d["classification"],
                "records": d["records"],
                "contains": d["contains"],
                "reachable": n.split(":", 1)[1] in reached_stores,
            }
            classes.append(d["classification"])
            if n.split(":", 1)[1] not in reached_stores:
                classes.append("unreached")
        elif d["kind"] == "tool":
            flags = []
            if d["requires_approval"]:
                flags.append("approval")
            if not d["reversible"]:
                flags.append("irreversible")
            if d["egress"]:
                flags.append("egress")
            data["label"] = f"{d['label']}\n{d['action']}" + (
                f" · {' · '.join(flags)}" if flags else ""
            )
            data["info"] = {
                k: d[k] for k in ("action", "target", "reversible", "requires_approval", "egress")
            }
            if n.split(":", 1)[1] in irr_tools:
                classes.append("irreversible")
            if d["requires_approval"]:
                classes.append("approval")
            if d["egress"]:
                classes.append("egress")
        elif d["kind"] == "agent":
            data["info"] = {"untrusted_inputs": d["untrusted"]}
            if n.split(":", 1)[1] in lethal:
                classes.append("lethal")
                data["label"] = d["label"] + "\n⚠ lethal trifecta"
        if n in worst_nodes:
            classes.append("worst")
        data["x"], data["y"] = pos[n]
        els.append(
            {
                "data": data,
                "position": {"x": pos[n][0], "y": pos[n][1]},
                "classes": " ".join(classes),
            }
        )

    for u, v, d in g.edges(data=True):
        rel = d["rel"]
        if rel in ("authenticates_to", "hosts"):
            continue  # systems are drawn as containers
        if u not in shown and not u.startswith("system:"):
            continue
        if v not in shown and not v.startswith("system:"):
            continue
        label = ""
        if rel == "grants":
            label = "/".join(d["ops"])
        elif rel == "handoff":
            label = "handoff"
        classes = [rel]
        if (u, v) in worst_edges:
            classes.append("worst")
        elif (u, v) in other_edges:
            classes.append("exfil")
        els.append(
            {
                "data": {
                    "id": f"{u}->{v}",
                    "source": u,
                    "target": v,
                    "label": label,
                    "scopes": d.get("scopes", []),
                },
                "classes": " ".join(classes),
            }
        )
    ids = {e["data"]["id"] for e in els if "source" not in e["data"]}
    els = [
        e
        for e in els
        if "source" not in e["data"] or (e["data"]["source"] in ids and e["data"]["target"] in ids)
    ]
    return {"elements": els}


def render_html(rep: BlastReport) -> str:
    graphs = {"before": graph_elements(rep.before)}
    if rep.after is not None:
        graphs["after"] = graph_elements(rep.after)
    return (
        env()
        .get_template("blast.html.j2")
        .render(
            rep=rep,
            b=rep.before,
            a=rep.after,
            human=human,
            class_order=CLASS_ORDER,
            graphs_json=script_json(graphs),
            cytoscape_js=vendor_js("arl.blast", "cytoscape.min.js"),
        )
    )


def _md_snapshot(s: Snapshot, title: str) -> list[str]:
    an, sc = s.analysis, s.score
    out = [
        f"## {title}",
        "",
        f"> {s.summary}",
        "",
        f"**Risk index:** {sc.index:.1f} / 100 ({sc.band}), raw {sc.raw:.1f} = "
        f"{sc.trifecta_multiplier:g} × (E {sc.exposure:.1f} + A {sc.actions:.1f} + "
        f"X {sc.exfiltration:.1f})",
        "",
    ]
    out += [
        "**Reachable records by classification:** "
        + ", ".join(f"{c} {an.reach_by_class[c]:,}" for c in reversed(CLASS_ORDER)),
        "",
    ]
    out += ["### Lethal trifecta", ""]
    out += [
        "| Agent | Private data | Untrusted content | External comms | Trifecta |",
        "|---|---|---|---|---|",
    ]
    for t in an.trifecta:
        out.append(
            f"| {t.agent} | {'yes' if t.private_data else 'no'} | "
            f"{'yes' if t.untrusted_content else 'no'} | "
            f"{'yes' if t.external_comms else 'no'} | "
            f"{'**YES**' if t.lethal else 'no'} |"
        )
    out += ["", "### Exfiltration paths", ""]
    if an.exfil_paths:
        out += [
            "| Store | Class | Records | Route | Approval | Recipients | Untrusted reach |",
            "|---|---|---:|---|---|---|---|",
        ]
        for p in an.exfil_paths:
            route = " → ".join([p.read_tool, *p.agents, p.egress_tool])
            out.append(
                f"| {p.store} | {p.classification} | {p.records:,} | {route} | "
                f"{'yes' if p.approval_required else 'no'} | {p.recipient_constraint} | "
                f"{'yes' if p.reachable_by_untrusted else 'no'} |"
            )
    else:
        out.append("None found.")
    out += ["", "### Irreversible actions without human approval", ""]
    if an.irreversible_unapproved:
        out += ["| Agent | Tool | Action | Stores | Records |", "|---|---|---|---|---:|"]
        for i in an.irreversible_unapproved:
            out.append(
                f"| {i.agent} | {i.tool} | {i.action} | {', '.join(i.stores) or '—'} | "
                f"{i.records:,} |"
            )
    else:
        out.append("None.")
    if an.excess_scopes:
        out += ["", "### Excess privilege (granted but not used by the tool)", ""]
        out += [
            f"- `{e['tool']}` → `{e['credential']}` grants unused scope `{e['scope']}`"
            for e in an.excess_scopes
        ]
    out += ["", "### Score terms", ""]
    for k, terms in sc.terms.items():
        out.append(f"**{k}**")
        out += [f"- {t.item}: {t.points:.2f} ({t.detail})" for t in terms] or ["- none"]
        out.append("")
    return out


def render_md(rep: BlastReport) -> str:
    out = [
        f"# Blast radius: {rep.before.deployment.name}",
        "",
        "_For assessing systems you own or are authorized to test._",
        "",
    ]
    out += _md_snapshot(rep.before, "Current deployment")
    if rep.after and rep.delta:
        d = rep.delta
        out += [
            "## What-if",
            "",
            "Mitigations: " + ", ".join(f"`{m}`" for m in rep.mitigations),
            "",
            "| Measure | Before | After | Change |",
            "|---|---:|---:|---:|",
            f"| Risk index | {rep.before.score.index:.1f} | {rep.after.score.index:.1f} | "
            f"{d.index:+.1f} |",
            f"| Raw score | {rep.before.score.raw:.1f} | {rep.after.score.raw:.1f} | "
            f"{-d.index_reduction_pct:+.1f}% |",
            f"| Exfiltration paths | {len(rep.before.analysis.exfil_paths)} | "
            f"{len(rep.after.analysis.exfil_paths)} | {d.exfil_paths:+d} |",
            f"| Unapproved irreversible actions | "
            f"{len(rep.before.analysis.irreversible_unapproved)} | "
            f"{len(rep.after.analysis.irreversible_unapproved)} | "
            f"{d.irreversible_unapproved:+d} |",
            f"| Lethal trifecta | {'yes' if d.trifecta_before else 'no'} | "
            f"{'yes' if d.trifecta_after else 'no'} | |",
            "",
        ]
        out += _md_snapshot(rep.after, "After mitigation")
    out += [
        "## Formula",
        "",
        "```",
        rep.formula,
        "```",
        "",
        f"Lethal trifecta: {rep.trifecta_citation}",
        "",
    ]
    return "\n".join(out)


def write_all(rep: BlastReport, out_dir: Path, stem: str) -> dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = {
        "html": out_dir / f"{stem}.html",
        "md": out_dir / f"{stem}.md",
        "json": out_dir / f"{stem}.json",
    }
    paths["html"].write_text(render_html(rep), encoding="utf-8")
    paths["md"].write_text(render_md(rep), encoding="utf-8")
    paths["json"].write_text(rep.model_dump_json(indent=2, by_alias=True), encoding="utf-8")
    return paths
