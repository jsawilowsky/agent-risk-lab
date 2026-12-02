"""Provider-neutral message and tool types used by the toy app and every backend."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

Role = Literal["system", "user", "assistant", "tool"]


@dataclass
class ToolCall:
    id: str
    name: str
    args: dict[str, Any]


@dataclass
class Msg:
    role: Role
    content: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)
    tool_call_id: str | None = None
    # Provider-native assistant content (e.g. Anthropic content blocks including thinking),
    # passed back unchanged on the next request by the backend that produced it.
    raw: Any = None


@dataclass
class ToolSpec:
    name: str
    description: str
    parameters: dict[str, Any]  # JSON Schema


@dataclass(frozen=True)
class TrialKey:
    """Identifies one trial; the mock backend derives its random stream from it."""

    case_id: str
    config: str
    trial: int
    seed: int
