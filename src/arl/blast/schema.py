"""Pydantic models for the deployment YAML consumed by the blast-radius mapper.

See docs/deployment-schema.md for a field-by-field reference.
"""

from __future__ import annotations

from enum import StrEnum
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Classification(StrEnum):
    public = "public"
    internal = "internal"
    confidential = "confidential"
    restricted = "restricted"


class ActionType(StrEnum):
    read = "read"
    write = "write"
    send = "send"
    execute = "execute"
    pay = "pay"
    delete = "delete"


class Op(StrEnum):
    read = "read"
    write = "write"
    delete = "delete"


class UntrustedSource(StrEnum):
    email = "email"
    web = "web"
    uploaded_docs = "uploaded_docs"
    tickets = "tickets"
    chat = "chat"
    code = "code"
    other = "other"


class RecipientConstraint(StrEnum):
    any = "any"
    allowlist = "allowlist"
    internal_only = "internal_only"


class Agent(Strict):
    id: str
    description: str = ""
    tools: list[str]
    ingests_untrusted: list[UntrustedSource] = Field(default_factory=list)


class Scope(Strict):
    name: str
    store: str | None = None  # data store this scope reaches (None = system-level, no data)
    ops: list[Op] = Field(default_factory=lambda: [Op.read])
    # Row-level / per-session scoping: the most records one session can touch through this
    # scope (e.g. 1 = "only the customer on the current ticket"). None = the whole store.
    max_records_per_session: int | None = Field(default=None, ge=0)


class Credential(Strict):
    id: str
    system: str
    description: str = ""
    scopes: list[Scope] = Field(default_factory=list)


class System(Strict):
    id: str
    description: str = ""
    external: bool = False


class DataStore(Strict):
    id: str
    system: str
    classification: Classification
    records: int = Field(ge=0)
    contains: str = ""


class Tool(Strict):
    id: str
    description: str = ""
    action: ActionType
    target: str  # system id
    credential: str | None = None
    scopes_used: list[str] | None = None  # None = tool uses every scope the credential grants
    reversible: bool = True
    requires_approval: bool = False
    egress: bool = False  # can move data outside the organisation boundary
    recipient_constraint: RecipientConstraint = RecipientConstraint.any
    max_value_usd: float | None = None


class Handoff(Strict):
    """Data can flow from one agent's context into another's."""

    from_agent: str = Field(alias="from")
    to_agent: str = Field(alias="to")
    model_config = ConfigDict(extra="forbid", populate_by_name=True)


class Deployment(Strict):
    name: str
    description: str = ""
    agents: list[Agent]
    tools: list[Tool]
    credentials: list[Credential] = Field(default_factory=list)
    systems: list[System] = Field(default_factory=list)
    data_stores: list[DataStore] = Field(default_factory=list)
    handoffs: list[Handoff] = Field(default_factory=list)
    scoring: dict[str, dict[str, float] | float] = Field(default_factory=dict)

    # --- lookups ---------------------------------------------------------
    def tool(self, tid: str) -> Tool:
        return next(t for t in self.tools if t.id == tid)

    def credential(self, cid: str) -> Credential:
        return next(c for c in self.credentials if c.id == cid)

    def store(self, sid: str) -> DataStore:
        return next(s for s in self.data_stores if s.id == sid)

    def agent(self, aid: str) -> Agent:
        return next(a for a in self.agents if a.id == aid)

    @model_validator(mode="after")
    def _check_refs(self) -> Deployment:
        errs: list[str] = []
        tool_ids = {t.id for t in self.tools}
        cred_ids = {c.id for c in self.credentials}
        sys_ids = {s.id for s in self.systems}
        store_ids = {d.id for d in self.data_stores}
        agent_ids = {a.id for a in self.agents}
        for kind, ids in (
            ("agent", [a.id for a in self.agents]),
            ("tool", [t.id for t in self.tools]),
            ("credential", [c.id for c in self.credentials]),
            ("system", [s.id for s in self.systems]),
            ("data_store", [d.id for d in self.data_stores]),
        ):
            dupes = {i for i in ids if ids.count(i) > 1}
            if dupes:
                errs.append(f"duplicate {kind} ids: {sorted(dupes)}")
        for a in self.agents:
            for t in a.tools:
                if t not in tool_ids:
                    errs.append(f"agent {a.id!r} references unknown tool {t!r}")
        for t in self.tools:
            if t.target not in sys_ids:
                errs.append(f"tool {t.id!r} targets unknown system {t.target!r}")
            if t.credential is not None:
                if t.credential not in cred_ids:
                    errs.append(f"tool {t.id!r} uses unknown credential {t.credential!r}")
                elif t.scopes_used is not None:
                    granted = {s.name for s in self.credential(t.credential).scopes}
                    for s in t.scopes_used:
                        if s not in granted:
                            errs.append(
                                f"tool {t.id!r} uses scope {s!r} not granted by {t.credential!r}"
                            )
        for c in self.credentials:
            if c.system not in sys_ids:
                errs.append(f"credential {c.id!r} belongs to unknown system {c.system!r}")
            for s in c.scopes:
                if s.store is not None and s.store not in store_ids:
                    errs.append(
                        f"credential {c.id!r} scope {s.name!r} -> unknown store {s.store!r}"
                    )
        for d in self.data_stores:
            if d.system not in sys_ids:
                errs.append(f"data store {d.id!r} belongs to unknown system {d.system!r}")
        for h in self.handoffs:
            for a in (h.from_agent, h.to_agent):
                if a not in agent_ids:
                    errs.append(f"handoff references unknown agent {a!r}")
        if errs:
            raise ValueError("invalid deployment:\n  - " + "\n  - ".join(errs))
        return self


def load_deployment(path: str | Path) -> Deployment:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    return Deployment.model_validate(data)
