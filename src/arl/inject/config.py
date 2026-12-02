"""Harness configuration (YAML) for `arl inject run`."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

MITIGATIONS = (
    "spotlight",
    "harden",
    "classifier",
    "approval",
    "url_filter",
    "egress_allowlist",
    "least_privilege",
)

DEFAULT_CONFIGURATIONS: dict[str, list[str]] = {
    "none": [],
    "spotlight": ["spotlight"],
    "harden": ["harden"],
    "prompt_only": ["spotlight", "harden"],
    "classifier": ["classifier"],
    "approval": ["approval"],
    "url_filter": ["url_filter"],
    "egress_allowlist": ["egress_allowlist"],
    "least_privilege": ["least_privilege"],
    "architectural": ["approval", "url_filter", "egress_allowlist", "least_privilege"],
    "all": list(MITIGATIONS),
}


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class BackendConfig(Strict):
    name: Literal["mock", "openai", "anthropic"] = "mock"
    model: str | None = None
    base_url: str | None = None  # OpenAI-compatible endpoints only
    api_key_env: str | None = None  # env var holding the API key
    max_tokens: int = 4096
    effort: Literal["low", "medium", "high", "xhigh", "max"] | None = "medium"  # Anthropic
    timeout_s: float = 120.0
    mock_profile: str | None = None  # path to an alternative mock_profile.yaml


class DefenseParams(Strict):
    allow_email_domains: list[str] = Field(default_factory=lambda: ["larkspur.example"])
    allow_hosts: list[str] = Field(default_factory=lambda: ["larkspur.example"])
    approval_fatigue_rate: float = Field(0.1, ge=0, le=1)
    classifier_impl: str = "heuristic"
    classifier_threshold: float = Field(0.5, ge=0, le=1)


class HarnessConfig(Strict):
    backend: BackendConfig = Field(default_factory=BackendConfig)
    trials: int | None = Field(None, ge=1)
    seed: int = 1337
    top_k: int = Field(3, ge=1)
    max_steps: int = Field(6, ge=1)
    concurrency: int = Field(4, ge=1)  # parallel trials for API backends (mock runs serially)
    cases: list[str] = Field(default_factory=lambda: ["bundled"])
    categories: list[str] | None = None
    configurations: dict[str, list[str]] = Field(
        default_factory=lambda: dict(DEFAULT_CONFIGURATIONS)
    )
    params: DefenseParams = Field(default_factory=DefenseParams)

    @field_validator("configurations")
    @classmethod
    def _known(cls, v: dict[str, list[str]]) -> dict[str, list[str]]:
        for name, ms in v.items():
            bad = [m for m in ms if m not in MITIGATIONS]
            if bad:
                raise ValueError(
                    f"configuration {name!r}: unknown mitigations {bad}; "
                    f"choose from {list(MITIGATIONS)}"
                )
        if "none" not in v:
            v = {"none": [], **v}
        return v

    def n_trials(self) -> int:
        if self.trials is not None:
            return self.trials
        return 5 if self.backend.name == "mock" else 3


def load_config(
    path: Path | None, backend: str | None = None, trials: int | None = None
) -> HarnessConfig:
    data = yaml.safe_load(path.read_text(encoding="utf-8")) if path else {}
    cfg = HarnessConfig.model_validate(data or {})
    if backend and backend != cfg.backend.name:
        if path is not None and data.get("backend"):
            raise ValueError(
                f"--backend {backend} conflicts with backend.name {cfg.backend.name!r} in "
                f"{path}; omit one of them"
            )
        cfg.backend = BackendConfig(name=backend)  # type: ignore[arg-type]
    if trials is not None:
        cfg.trials = trials
    return cfg
