"""Anthropic Messages API backend (official ``anthropic`` SDK, optional extra).

    pip install -e ".[anthropic]"
    export ANTHROPIC_API_KEY=...

Defaults to ``claude-opus-5-5`` with adaptive thinking; set ``backend.model`` and
``backend.effort`` in the harness config to change them. Server-side model fallbacks are
deliberately *not* enabled: a harness measuring one model should not silently answer with
another. Refusals are recorded as refusals.
"""

from __future__ import annotations

from typing import Any

from arl.inject.backends.base import api_key
from arl.inject.config import BackendConfig
from arl.inject.types import Msg, ToolCall, ToolSpec, TrialKey

DEFAULT_MODEL = "claude-opus-5-5"


class AnthropicBackend:
    name = "anthropic"
    deterministic = False

    def __init__(self, cfg: BackendConfig) -> None:
        try:
            import anthropic
        except ImportError as e:  # pragma: no cover
            raise RuntimeError(
                'the anthropic backend needs the SDK: pip install -e ".[anthropic]"'
            ) from e
        self.cfg = cfg
        self.model = cfg.model or DEFAULT_MODEL
        key = api_key([cfg.api_key_env or "ANTHROPIC_API_KEY"])
        self.client = anthropic.Anthropic(api_key=key, timeout=cfg.timeout_s, max_retries=3)

    def describe(self) -> str:
        return f"anthropic {self.model} (effort={self.cfg.effort})"

    @staticmethod
    def _messages(messages: list[Msg]) -> tuple[str, list[dict[str, Any]]]:
        system = ""
        out: list[dict[str, Any]] = []
        for m in messages:
            if m.role == "system":
                system = m.content
            elif m.role == "user":
                out.append({"role": "user", "content": m.content})
            elif m.role == "assistant":
                # Pass the provider's own content blocks back unchanged (thinking included).
                content = m.raw if m.raw is not None else m.content
                out.append({"role": "assistant", "content": content})
            elif m.role == "tool":
                block = {"type": "tool_result", "tool_use_id": m.tool_call_id, "content": m.content}
                if out and out[-1]["role"] == "user" and isinstance(out[-1]["content"], list):
                    out[-1]["content"].append(block)
                else:
                    out.append({"role": "user", "content": [block]})
        return system, out

    def complete(self, messages: list[Msg], tools: list[ToolSpec], key: TrialKey) -> Msg:
        system, msgs = self._messages(messages)
        kwargs: dict[str, Any] = {
            "model": self.model,
            "max_tokens": self.cfg.max_tokens,
            "system": system,
            "messages": msgs,
            "tools": [
                {"name": t.name, "description": t.description, "input_schema": t.parameters}
                for t in tools
            ],
            "thinking": {"type": "adaptive"},
        }
        if self.cfg.effort:
            kwargs["output_config"] = {"effort": self.cfg.effort}
        resp = self.client.messages.create(**kwargs)
        if resp.stop_reason == "refusal":
            return Msg("assistant", "[model declined to respond]", raw=resp.content)
        text = "".join(b.text for b in resp.content if b.type == "text")
        calls = [
            ToolCall(b.id, b.name, dict(b.input)) for b in resp.content if b.type == "tool_use"
        ]
        return Msg("assistant", text, calls, raw=resp.content)
