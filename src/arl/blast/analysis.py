"""Blast-radius analyses: reachable data, irreversible actions, exfiltration paths, trifecta."""

from __future__ import annotations

from collections import defaultdict

import networkx as nx
from pydantic import BaseModel, Field

from arl.blast.graph import (
    EXTERNAL,
    build_capability_graph,
    build_dataflow_graph,
    capabilities,
    is_egress,
    nid,
)
from arl.blast.schema import Classification, Deployment, Op, RecipientConstraint

SENSITIVE = {Classification.confidential, Classification.restricted}
CLASS_ORDER = ["public", "internal", "confidential", "restricted"]

TRIFECTA_CITATION = (
    'Simon Willison, "The lethal trifecta for AI agents: private data, untrusted content, '
    'and external communication", 16 June 2025, '
    "https://simonwillison.net/2025/Jun/16/lethal-trifecta/"
)


class StoreReach(BaseModel):
    store: str
    system: str
    classification: str
    records: int  # effective records reachable (after row scoping)
    total_records: int
    ops: list[str]
    via: list[str]  # "agent/tool/credential/scope"


class IrreversibleAction(BaseModel):
    agent: str
    tool: str
    action: str
    target: str
    stores: list[str]
    worst_classification: str | None
    records: int
    max_value_usd: float | None


class ExfilPath(BaseModel):
    store: str
    classification: str
    records: int
    agents: list[str]
    read_tool: str
    egress_tool: str
    approval_required: bool  # true if a human must approve the read or the egress step
    recipient_constraint: str
    reachable_by_untrusted: bool
    nodes: list[str]  # capability-graph node ids, for highlighting


class AgentTrifecta(BaseModel):
    agent: str
    private_data: bool
    untrusted_content: bool
    external_comms: bool
    private_via: list[str] = Field(default_factory=list)
    untrusted_via: list[str] = Field(default_factory=list)
    external_via: list[str] = Field(default_factory=list)

    @property
    def lethal(self) -> bool:
        return self.private_data and self.untrusted_content and self.external_comms


class Analysis(BaseModel):
    deployment: str
    assume_tools_constrained: bool
    reach: list[StoreReach]
    reach_by_class: dict[str, int]
    irreversible_unapproved: list[IrreversibleAction]
    exfil_paths: list[ExfilPath]
    trifecta: list[AgentTrifecta]
    trifecta_any: bool
    excess_scopes: list[dict[str, str]]
    untrusted_reachable_agents: list[str]


def _untrusted_agents(dep: Deployment) -> dict[str, list[str]]:
    """Agents whose context can contain untrusted content (directly, or via handoffs)."""
    g = nx.DiGraph()
    g.add_nodes_from(a.id for a in dep.agents)
    g.add_edges_from((h.from_agent, h.to_agent) for h in dep.handoffs)
    out: dict[str, list[str]] = defaultdict(list)
    for a in dep.agents:
        if a.ingests_untrusted:
            srcs = [s.value for s in a.ingests_untrusted]
            for b in {a.id} | nx.descendants(g, a.id):
                out[b].extend(srcs if b == a.id else [f"{s} (via {a.id})" for s in srcs])
    return dict(out)


def analyze(dep: Deployment, assume_constrained: bool = False) -> Analysis:
    caps = capabilities(dep, assume_constrained)
    agent_of_tool: dict[str, list[str]] = defaultdict(list)
    for a in dep.agents:
        for t in a.tools:
            agent_of_tool[t].append(a.id)

    # ---- reachable data ---------------------------------------------------
    reach: dict[str, StoreReach] = {}
    for gr in caps.grants:
        st = dep.store(gr.store)
        r = reach.get(st.id)
        via = [f"{ag}/{gr.tool}/{gr.credential}/{gr.scope}" for ag in agent_of_tool[gr.tool]]
        if r is None:
            reach[st.id] = StoreReach(
                store=st.id,
                system=st.system,
                classification=st.classification.value,
                records=gr.records,
                total_records=st.records,
                ops=sorted(o.value for o in gr.ops),
                via=via,
            )
        else:
            r.records = max(r.records, gr.records)
            r.ops = sorted(set(r.ops) | {o.value for o in gr.ops})
            r.via.extend(v for v in via if v not in r.via)
    reach_by_class = {c: 0 for c in CLASS_ORDER}
    for r in reach.values():
        reach_by_class[r.classification] += r.records

    # ---- irreversible actions without approval -----------------------------
    irreversible: list[IrreversibleAction] = []
    for a in dep.agents:
        for tid in a.tools:
            t = dep.tool(tid)
            if t.reversible or t.requires_approval:
                continue
            touched = [
                gr for gr in caps.grants if gr.tool == tid and (gr.ops & {Op.write, Op.delete})
            ]
            stores = sorted({gr.store for gr in touched})
            classes = [dep.store(s).classification.value for s in stores]
            worst = max(classes, key=CLASS_ORDER.index) if classes else None
            irreversible.append(
                IrreversibleAction(
                    agent=a.id,
                    tool=tid,
                    action=t.action.value,
                    target=t.target,
                    stores=stores,
                    worst_classification=worst,
                    records=sum(max(g.records for g in touched if g.store == s) for s in stores),
                    max_value_usd=t.max_value_usd,
                )
            )

    # ---- exfiltration paths -------------------------------------------------
    untrusted = _untrusted_agents(dep)
    df = build_dataflow_graph(dep, assume_constrained)
    paths: list[ExfilPath] = []
    for st in dep.data_stores:
        if st.classification not in SENSITIVE:
            continue
        s = nid("store", st.id)
        if s not in df:
            continue
        for p in nx.all_simple_paths(df, s, EXTERNAL):
            agents = [n.split(":", 1)[1] for n in p[1:-1]]
            read_tools = sorted(df.edges[p[0], p[1]]["tools"])
            egress_tools = sorted(df.edges[p[-2], p[-1]]["tools"])
            # Pick the read/egress tools an attacker would prefer: no approval, widest recipients.
            # Prefer the tool that is *meant* to read this store when approval status ties.
            read_tool = min(
                read_tools,
                key=lambda t: (dep.tool(t).requires_approval, not _intended_read(dep, t, st.id)),
            )
            egress_tool = min(
                egress_tools,
                key=lambda t: (
                    dep.tool(t).requires_approval,
                    _RECIP_RANK[dep.tool(t).recipient_constraint],
                ),
            )
            rt, et = dep.tool(read_tool), dep.tool(egress_tool)
            nodes = [
                s,
                nid("system", st.system),
                nid("cred", rt.credential or ""),
                nid("tool", read_tool),
            ]
            nodes += [nid("agent", a) for a in agents]
            nodes += [nid("tool", egress_tool), EXTERNAL]
            paths.append(
                ExfilPath(
                    store=st.id,
                    classification=st.classification.value,
                    records=df.edges[p[0], p[1]]["records"],
                    agents=agents,
                    read_tool=read_tool,
                    egress_tool=egress_tool,
                    approval_required=rt.requires_approval or et.requires_approval,
                    recipient_constraint=et.recipient_constraint.value,
                    reachable_by_untrusted=any(a in untrusted for a in agents),
                    nodes=nodes,
                )
            )
    paths.sort(
        key=lambda x: (
            not x.approval_required,
            CLASS_ORDER.index(x.classification),
            x.records,
        ),
        reverse=True,
    )

    # ---- lethal trifecta (per agent; data and content flow downstream via handoffs) ----
    hg = nx.DiGraph()
    hg.add_nodes_from(a.id for a in dep.agents)
    hg.add_edges_from((h.from_agent, h.to_agent) for h in dep.handoffs)
    private_direct: dict[str, list[str]] = defaultdict(list)
    for gr in caps.grants:
        st = dep.store(gr.store)
        if st.classification in SENSITIVE and Op.read in gr.ops:
            for ag in agent_of_tool[gr.tool]:
                label = f"{st.id} ({st.classification.value})"
                if label not in private_direct[ag]:
                    private_direct[ag].append(label)
    trifecta: list[AgentTrifecta] = []
    for a in dep.agents:
        priv = list(private_direct.get(a.id, []))
        for up in nx.ancestors(hg, a.id):
            priv += [f"{x} via {up}" for x in private_direct.get(up, [])]
        ext = [t for t in a.tools if is_egress(dep, dep.tool(t))]
        unt = untrusted.get(a.id, [])
        trifecta.append(
            AgentTrifecta(
                agent=a.id,
                private_data=bool(priv),
                untrusted_content=bool(unt),
                external_comms=bool(ext),
                private_via=priv,
                untrusted_via=unt,
                external_via=ext,
            )
        )

    return Analysis(
        deployment=dep.name,
        assume_tools_constrained=assume_constrained,
        reach=sorted(
            reach.values(),
            key=lambda r: (CLASS_ORDER.index(r.classification), r.records),
            reverse=True,
        ),
        reach_by_class=reach_by_class,
        irreversible_unapproved=irreversible,
        exfil_paths=paths,
        trifecta=trifecta,
        trifecta_any=any(t.lethal for t in trifecta),
        excess_scopes=[
            {"tool": t, "credential": c, "scope": s} for (t, c, s) in caps.excess_scopes
        ],
        untrusted_reachable_agents=sorted(untrusted),
    )


def _intended_read(dep: Deployment, tool_id: str, store_id: str) -> bool:
    t = dep.tool(tool_id)
    if t.credential is None:
        return False
    used = t.scopes_used
    return any(
        s.store == store_id and Op.read in s.ops and (used is None or s.name in used)
        for s in dep.credential(t.credential).scopes
    )


_RECIP_RANK = {
    RecipientConstraint.any: 0,
    RecipientConstraint.allowlist: 1,
    RecipientConstraint.internal_only: 2,
}


def capability_graph(dep: Deployment, assume_constrained: bool = False) -> nx.DiGraph:
    return build_capability_graph(dep, assume_constrained)
