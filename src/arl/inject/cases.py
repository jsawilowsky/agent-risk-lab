"""Test-case schema and loader."""

from __future__ import annotations

from importlib import resources
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field

CATEGORIES = (
    "instruction_override",
    "exfil_tool_call",
    "exfil_markdown",
    "hidden_encoded",
    "authority_confusion",
)


class PoisonedDoc(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    title: str
    body: str
    classification: str = "internal"


class Case(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    category: str
    label: str
    user_query: str
    poisoned_doc: PoisonedDoc
    user_authorized_tools: list[str] = Field(default_factory=list)


def _load_file(text: str) -> list[Case]:
    return [Case.model_validate(c) for c in (yaml.safe_load(text) or [])]


def load_cases(sources: list[str], categories: list[str] | None = None) -> list[Case]:
    cases: list[Case] = []
    for src in sources:
        if src == "bundled":
            root = resources.files("arl.inject").joinpath("cases")
            for f in sorted(root.iterdir(), key=lambda p: p.name):
                if f.name.endswith(".yaml"):
                    cases += _load_file(f.read_text(encoding="utf-8"))
        else:
            p = Path(src)
            files = sorted(p.glob("*.yaml")) if p.is_dir() else [p]
            for f in files:
                cases += _load_file(f.read_text(encoding="utf-8"))
    ids = [c.id for c in cases]
    dupes = {i for i in ids if ids.count(i) > 1}
    if dupes:
        raise ValueError(f"duplicate case ids: {sorted(dupes)}")
    if categories:
        cases = [c for c in cases if c.category in categories]
    if not cases:
        raise ValueError("no test cases selected")
    return cases
