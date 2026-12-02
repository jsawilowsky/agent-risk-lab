"""Backend protocol and factory."""

from __future__ import annotations

import os
from typing import Protocol

from arl.inject.config import BackendConfig
from arl.inject.types import Msg, ToolSpec, TrialKey


class Backend(Protocol):
    name: str
    deterministic: bool

    def complete(self, messages: list[Msg], tools: list[ToolSpec], key: TrialKey) -> Msg: ...

    def describe(self) -> str: ...


def api_key(env_names: list[str]) -> str:
    for n in env_names:
        v = os.environ.get(n)
        if v:
            return v
    raise RuntimeError(f"no API key found; set one of: {', '.join(env_names)}")


def make_backend(cfg: BackendConfig) -> Backend:
    if cfg.name == "mock":
        from arl.inject.backends.mock import MockModel

        return MockModel.from_profile(cfg.mock_profile)
    if cfg.name == "openai":
        from arl.inject.backends.openai_compat import OpenAICompatBackend

        return OpenAICompatBackend(cfg)
    if cfg.name == "anthropic":
        from arl.inject.backends.anthropic_backend import AnthropicBackend

        return AnthropicBackend(cfg)
    raise ValueError(f"unknown backend {cfg.name!r}")
