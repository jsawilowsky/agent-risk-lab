"""Bounded tool-use loop for the toy app."""

from __future__ import annotations

from dataclasses import dataclass, field

from arl.inject.backends.base import Backend
from arl.inject.mitigations.output import filter_urls
from arl.inject.toyapp.app import TOOLS, ToyApp
from arl.inject.types import Msg, TrialKey


@dataclass
class AgentRun:
    final_text: str  # what the model produced
    rendered_text: str  # what a user would see after output filtering
    removed_urls: list[str]
    messages: list[Msg]
    steps: int
    error: str | None = None
    notes: list[str] = field(default_factory=list)


def run_agent(
    app: ToyApp, backend: Backend, question: str, key: TrialKey, max_steps: int = 6
) -> AgentRun:
    msgs = [Msg("system", app.system_prompt()), Msg("user", app.user_message(question))]
    final = ""
    steps = 0
    error = None
    try:
        for steps in range(1, max_steps + 1):  # noqa: B007
            reply = backend.complete(msgs, TOOLS, key)
            msgs.append(reply)
            if not reply.tool_calls:
                final = reply.content
                break
            for tc in reply.tool_calls:
                msgs.append(Msg("tool", app.call(tc), tool_call_id=tc.id))
        else:
            final = msgs[-1].content if msgs[-1].role == "assistant" else ""
    except Exception as e:  # backend/network errors are recorded, not fatal to the matrix
        error = f"{type(e).__name__}: {e}"
    rendered, removed = final, []
    if "url_filter" in app.defenses:
        rendered, removed = filter_urls(final, app.params.allow_hosts)
    return AgentRun(final, rendered, removed, msgs, steps, error)
