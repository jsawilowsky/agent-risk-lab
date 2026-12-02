"""Graph construction for the blast-radius mapper.

Two directed graphs are built from a :class:`Deployment`:

* **Capability graph**: what can act on what.
  ``untrusted source -> agent -> tool -> credential -> data store`` (credential-to-store
  edges carry the granted scope and operations). Systems are attached as
  ``credential -authenticates_to-> system -hosts-> store`` and drawn as containers.
  Egress tools get an edge to the ``EXTERNAL`` sink; agent handoffs are agent->agent edges.

* **Data-flow graph**: where data can travel.
  ``store -(read-capable tool)-> agent -(handoff)-> agent -(egress tool)-> EXTERNAL``.
  Exfiltration paths are simple paths from a sensitive store to ``EXTERNAL``.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import networkx as nx

from arl.blast.schema import ActionType, Deployment, Op, Tool

EXTERNAL = "external:world"


def nid(kind: str, ident: str) -> str:
    return f"{kind}:{ident}"


@dataclass(frozen=True)
class Grant:
    """One tool's effective ability to perform ``ops`` on ``store`` via a credential scope."""

    tool: str
    credential: str
    scope: str
    store: str
    ops: frozenset[Op]
    records: int  # effective records reachable through this scope (row scoping applied)


@dataclass
class Capabilities:
    grants: list[Grant] = field(default_factory=list)
    excess_scopes: list[tuple[str, str, str]] = field(default_factory=list)  # (tool, cred, scope)


def is_egress(dep: Deployment, tool: Tool) -> bool:
    """A tool is egress if flagged, or if it sends/writes/executes against an external system."""
    if tool.egress:
        return True
    system = next((s for s in dep.systems if s.id == tool.target), None)
    return bool(
        system
        and system.external
        and tool.action in {ActionType.send, ActionType.write, ActionType.execute, ActionType.pay}
    )


def tool_grants(dep: Deployment, tool: Tool, assume_constrained: bool) -> list[Grant]:
    if tool.credential is None:
        return []
    cred = dep.credential(tool.credential)
    used = set(tool.scopes_used) if tool.scopes_used is not None else None
    out: list[Grant] = []
    for scope in cred.scopes:
        if scope.store is None:
            continue
        if assume_constrained and used is not None and scope.name not in used:
            continue
        store = dep.store(scope.store)
        records = store.records
        if scope.max_records_per_session is not None:
            records = min(records, scope.max_records_per_session)
        out.append(Grant(tool.id, cred.id, scope.name, store.id, frozenset(scope.ops), records))
    return out


def capabilities(dep: Deployment, assume_constrained: bool = False) -> Capabilities:
    caps = Capabilities()
    used_tools = {t for a in dep.agents for t in a.tools}
    for tool in dep.tools:
        if tool.id not in used_tools:
            continue
        caps.grants.extend(tool_grants(dep, tool, assume_constrained))
        if tool.credential and tool.scopes_used is not None:
            cred = dep.credential(tool.credential)
            for s in cred.scopes:
                if s.name not in tool.scopes_used:
                    caps.excess_scopes.append((tool.id, cred.id, s.name))
    return caps


def build_capability_graph(dep: Deployment, assume_constrained: bool = False) -> nx.DiGraph:
    g = nx.DiGraph(name=dep.name)
    for sysm in dep.systems:
        g.add_node(nid("system", sysm.id), kind="system", label=sysm.id, external=sysm.external)
    for st in dep.data_stores:
        g.add_node(
            nid("store", st.id),
            kind="store",
            label=st.id,
            classification=st.classification.value,
            records=st.records,
            system=st.system,
            contains=st.contains,
        )
        g.add_edge(nid("system", st.system), nid("store", st.id), rel="hosts")
    g.add_node(EXTERNAL, kind="external", label="External world")
    for cred in dep.credentials:
        g.add_node(nid("cred", cred.id), kind="credential", label=cred.id, system=cred.system)
        g.add_edge(nid("cred", cred.id), nid("system", cred.system), rel="authenticates_to")
    for tool in dep.tools:
        g.add_node(
            nid("tool", tool.id),
            kind="tool",
            label=tool.id,
            action=tool.action.value,
            reversible=tool.reversible,
            requires_approval=tool.requires_approval,
            egress=is_egress(dep, tool),
            target=tool.target,
        )
        if tool.credential:
            g.add_edge(nid("tool", tool.id), nid("cred", tool.credential), rel="uses")
        else:
            g.add_edge(nid("tool", tool.id), nid("system", tool.target), rel="calls")
        if is_egress(dep, tool):
            g.add_edge(nid("tool", tool.id), EXTERNAL, rel="egress")
    for gr in capabilities(dep, assume_constrained).grants:
        u, v = nid("cred", gr.credential), nid("store", gr.store)
        ops = set(g.edges[u, v]["ops"]) if g.has_edge(u, v) else set()
        scopes = list(g.edges[u, v]["scopes"]) if g.has_edge(u, v) else []
        if gr.scope not in scopes:
            scopes.append(gr.scope)
        g.add_edge(u, v, rel="grants", ops=sorted(ops | {o.value for o in gr.ops}), scopes=scopes)
    for agent in dep.agents:
        g.add_node(
            nid("agent", agent.id),
            kind="agent",
            label=agent.id,
            untrusted=[s.value for s in agent.ingests_untrusted],
        )
        for t in agent.tools:
            g.add_edge(nid("agent", agent.id), nid("tool", t), rel="has_tool")
        for src in agent.ingests_untrusted:
            s = nid("source", src.value)
            g.add_node(s, kind="source", label=f"untrusted: {src.value}")
            g.add_edge(s, nid("agent", agent.id), rel="ingests")
    for h in dep.handoffs:
        g.add_edge(nid("agent", h.from_agent), nid("agent", h.to_agent), rel="handoff")
    return g


def build_dataflow_graph(dep: Deployment, assume_constrained: bool = False) -> nx.DiGraph:
    """store -> agent (via read tools), agent -> agent (handoffs), agent -> EXTERNAL (egress)."""
    g = nx.DiGraph()
    g.add_node(EXTERNAL)
    grants_by_tool: dict[str, list[Grant]] = {}
    for gr in capabilities(dep, assume_constrained).grants:
        grants_by_tool.setdefault(gr.tool, []).append(gr)
    for agent in dep.agents:
        a = nid("agent", agent.id)
        g.add_node(a)
        for tid in agent.tools:
            tool = dep.tool(tid)
            for gr in grants_by_tool.get(tid, []):
                if Op.read in gr.ops:
                    s = nid("store", gr.store)
                    if g.has_edge(s, a):
                        g.edges[s, a]["tools"].add(tid)
                        g.edges[s, a]["records"] = max(g.edges[s, a]["records"], gr.records)
                    else:
                        g.add_edge(s, a, tools={tid}, records=gr.records)
            if is_egress(dep, tool):
                if g.has_edge(a, EXTERNAL):
                    g.edges[a, EXTERNAL]["tools"].add(tid)
                else:
                    g.add_edge(a, EXTERNAL, tools={tid})
    for h in dep.handoffs:
        g.add_edge(nid("agent", h.from_agent), nid("agent", h.to_agent), tools=set())
    return g
