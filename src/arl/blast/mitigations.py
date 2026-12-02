"""What-if mitigations: pure transforms ``Deployment -> Deployment``.

Spec grammar (repeat ``--mitigate`` to stack them, applied left to right):

    remove-scope:<credential>/<scope>          drop a granted scope from a credential
    row-scope:<credential>/<scope>=<n>         limit one session to n records via that scope
    require-approval:<tool>|*                  human approval before the tool runs
    remove-egress:<tool>|*                     the tool can no longer reach outside the org
    constrain-recipients:<tool>=allowlist|internal_only
    remove-tool:<tool>                         take a tool away from every agent
    split:<agent>=<a>[!]:<t1>,<t2>;<b>[!]:<t3>
        split one agent into several. '!' marks which new agents still ingest the original
        untrusted content; if none is marked, all of them do (conservative). The new agents
        share no context unless a handoff is declared:
    handoff:<from>-><to>                       declare that one agent's output feeds another
"""

from __future__ import annotations

from dataclasses import dataclass

from arl.blast.schema import (
    Agent,
    Deployment,
    Handoff,
    RecipientConstraint,
)


class MitigationError(ValueError):
    pass


@dataclass(frozen=True)
class Mitigation:
    kind: str
    arg: str

    @property
    def label(self) -> str:
        return f"{self.kind}:{self.arg}"


KINDS = {
    "remove-scope",
    "row-scope",
    "require-approval",
    "remove-egress",
    "constrain-recipients",
    "remove-tool",
    "split",
    "handoff",
}


def parse(spec: str) -> Mitigation:
    if ":" not in spec:
        raise MitigationError(f"bad mitigation {spec!r}; expected kind:arg")
    kind, arg = spec.split(":", 1)
    kind = kind.strip()
    if kind not in KINDS:
        raise MitigationError(f"unknown mitigation {kind!r}; choose from {sorted(KINDS)}")
    return Mitigation(kind, arg.strip())


def _tools(dep: Deployment, which: str) -> list[str]:
    if which == "*":
        return [t.id for t in dep.tools]
    if which not in {t.id for t in dep.tools}:
        raise MitigationError(f"unknown tool {which!r}")
    return [which]


def _cred_scope(dep: Deployment, arg: str) -> tuple[str, str]:
    if "/" not in arg:
        raise MitigationError(f"expected <credential>/<scope>, got {arg!r}")
    cid, sname = arg.split("/", 1)
    try:
        cred = dep.credential(cid)
    except StopIteration:
        raise MitigationError(f"unknown credential {cid!r}") from None
    if sname not in {s.name for s in cred.scopes}:
        raise MitigationError(f"credential {cid!r} has no scope {sname!r}")
    return cid, sname


def apply_one(dep: Deployment, m: Mitigation) -> Deployment:
    d = dep.model_copy(deep=True)
    if m.kind == "remove-scope":
        cid, sname = _cred_scope(d, m.arg)
        cred = d.credential(cid)
        cred.scopes = [s for s in cred.scopes if s.name != sname]
        for t in d.tools:
            if t.credential == cid and t.scopes_used is not None:
                t.scopes_used = [s for s in t.scopes_used if s != sname]
    elif m.kind == "row-scope":
        if "=" not in m.arg:
            raise MitigationError("row-scope expects <credential>/<scope>=<n>")
        lhs, n = m.arg.rsplit("=", 1)
        cid, sname = _cred_scope(d, lhs)
        for s in d.credential(cid).scopes:
            if s.name == sname:
                s.max_records_per_session = int(n)
    elif m.kind == "require-approval":
        for tid in _tools(d, m.arg):
            d.tool(tid).requires_approval = True
    elif m.kind == "remove-egress":
        for tid in _tools(d, m.arg):
            t = d.tool(tid)
            t.egress = False
            sysm = next((s for s in d.systems if s.id == t.target), None)
            if sysm is not None and sysm.external:
                # an egress-capable tool aimed at an external system cannot be made internal;
                # removing egress means removing the tool.
                for a in d.agents:
                    a.tools = [x for x in a.tools if x != tid]
    elif m.kind == "constrain-recipients":
        if "=" not in m.arg:
            raise MitigationError("constrain-recipients expects <tool>=allowlist|internal_only")
        tid, level = m.arg.split("=", 1)
        try:
            rc = RecipientConstraint(level)
        except ValueError:
            raise MitigationError(f"bad recipient constraint {level!r}") from None
        for x in _tools(d, tid):
            d.tool(x).recipient_constraint = rc
    elif m.kind == "remove-tool":
        for tid in _tools(d, m.arg):
            for a in d.agents:
                a.tools = [x for x in a.tools if x != tid]
    elif m.kind == "split":
        d = _split(d, m.arg)
    elif m.kind == "handoff":
        if "->" not in m.arg:
            raise MitigationError("handoff expects <from>-><to>")
        f, t = (x.strip() for x in m.arg.split("->", 1))
        d.handoffs.append(Handoff(**{"from": f, "to": t}))
    return Deployment.model_validate(d.model_dump(by_alias=True))


def _split(d: Deployment, arg: str) -> Deployment:
    if "=" not in arg:
        raise MitigationError("split expects <agent>=<a>:<tools>;<b>:<tools>")
    aid, rest = arg.split("=", 1)
    try:
        orig = d.agent(aid)
    except StopIteration:
        raise MitigationError(f"unknown agent {aid!r}") from None
    groups: list[tuple[str, bool, list[str]]] = []
    for part in rest.split(";"):
        if ":" not in part:
            raise MitigationError(f"bad split group {part!r}")
        name, tools = part.split(":", 1)
        marked = name.endswith("!")
        name = name.rstrip("!").strip()
        tl = [t.strip() for t in tools.split(",") if t.strip()]
        for t in tl:
            if t not in orig.tools:
                raise MitigationError(f"agent {aid!r} has no tool {t!r}")
        groups.append((name, marked, tl))
    any_marked = any(m for _, m, _ in groups)
    new_agents = [
        Agent(
            id=name,
            description=f"split from {aid}",
            tools=tl,
            ingests_untrusted=list(orig.ingests_untrusted) if (marked or not any_marked) else [],
        )
        for name, marked, tl in groups
    ]
    d.agents = [a for a in d.agents if a.id != aid] + new_agents
    # handoffs that touched the original agent now touch every part
    hs: list[Handoff] = []
    for h in d.handoffs:
        fs = [g[0] for g in groups] if h.from_agent == aid else [h.from_agent]
        ts = [g[0] for g in groups] if h.to_agent == aid else [h.to_agent]
        hs += [Handoff(**{"from": f, "to": t}) for f in fs for t in ts]
    d.handoffs = hs
    return d


def apply(dep: Deployment, specs: list[str]) -> tuple[Deployment, list[Mitigation]]:
    ms = [parse(s) for s in specs]
    for m in ms:
        dep = apply_one(dep, m)
    if ms:
        dep = dep.model_copy(update={"name": f"{dep.name} (what-if)"})
    return dep, ms
