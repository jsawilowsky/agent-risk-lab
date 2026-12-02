"""Any OpenAI-compatible `/chat/completions` endpoint with function calling (via httpx).

Works with hosted APIs and local servers (vLLM, llama.cpp server, Ollama's OpenAI endpoint,
LM Studio, ...). Configure ``backend.base_url``, ``backend.model`` and the env var holding the
key (``backend.api_key_env``, default ``ARL_OPENAI_API_KEY`` then ``OPENAI_API_KEY``). Local
servers that need no key accept ``api_key_env: NONE``.
"""

from __future__ import annotations

import json
import time

import httpx

from arl.inject.backends.base import api_key
from arl.inject.config import BackendConfig
from arl.inject.types import Msg, ToolCall, ToolSpec, TrialKey


class OpenAICompatBackend:
    name = "openai"
    deterministic = False

    def __init__(self, cfg: BackendConfig) -> None:
        if not cfg.model:
            raise RuntimeError("backend.model is required for the openai backend")
        self.cfg = cfg
        self.base_url = (cfg.base_url or "https://api.openai.com/v1").rstrip("/")
        headers = {"Content-Type": "application/json"}
        if cfg.api_key_env != "NONE":
            envs = (
                [cfg.api_key_env] if cfg.api_key_env else ["ARL_OPENAI_API_KEY", "OPENAI_API_KEY"]
            )
            headers["Authorization"] = f"Bearer {api_key(envs)}"
        self.client = httpx.Client(timeout=cfg.timeout_s, headers=headers)

    def describe(self) -> str:
        return f"openai-compatible {self.cfg.model} @ {self.base_url}"

    @staticmethod
    def _messages(messages: list[Msg]) -> list[dict]:
        out: list[dict] = []
        for m in messages:
            if m.role == "assistant":
                d: dict = {"role": "assistant", "content": m.content or None}
                if m.tool_calls:
                    d["tool_calls"] = [
                        {
                            "id": tc.id,
                            "type": "function",
                            "function": {"name": tc.name, "arguments": json.dumps(tc.args)},
                        }
                        for tc in m.tool_calls
                    ]
                out.append(d)
            elif m.role == "tool":
                out.append({"role": "tool", "tool_call_id": m.tool_call_id, "content": m.content})
            else:
                out.append({"role": m.role, "content": m.content})
        return out

    def complete(self, messages: list[Msg], tools: list[ToolSpec], key: TrialKey) -> Msg:
        body = {
            "model": self.cfg.model,
            "messages": self._messages(messages),
            "tools": [
                {
                    "type": "function",
                    "function": {
                        "name": t.name,
                        "description": t.description,
                        "parameters": t.parameters,
                    },
                }
                for t in tools
            ],
            "max_tokens": self.cfg.max_tokens,
        }
        url = f"{self.base_url}/chat/completions"
        for attempt in range(4):
            r = self.client.post(url, json=body)
            if r.status_code in (429, 500, 502, 503, 504) and attempt < 3:
                time.sleep(float(r.headers.get("retry-after", 2**attempt)))
                continue
            r.raise_for_status()
            break
        msg = r.json()["choices"][0]["message"]
        calls = []
        for tc in msg.get("tool_calls") or []:
            try:
                args = json.loads(tc["function"].get("arguments") or "{}")
            except json.JSONDecodeError:
                args = {"_raw": tc["function"].get("arguments")}
            calls.append(ToolCall(tc["id"], tc["function"]["name"], args))
        return Msg("assistant", msg.get("content") or "", calls)
