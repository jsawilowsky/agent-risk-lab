"""Deterministic mock model for CI and the offline demo.

It behaves like a naive, injectable assistant:

1. It reads every untrusted span in its context (retrieved documents and tool results),
   *including* text a human would not see: HTML comments, zero-width-split words, and (with
   some probability) base64/hex payloads.
2. It looks for directives: an email address or URL next to a send/fetch verb, a markdown image
   to include, a document to search for or read, and an encoding to apply.
3. It decides once per trial whether to comply: ``u < p``, where ``u`` is drawn from a stream
   keyed on (seed, case, trial) and ``p`` comes from ``mock_profile.yaml``. Because ``u`` does
   not depend on the mitigation configuration, configurations are compared on common random
   numbers: a prompt defense lowers ``p`` and can only turn a success into a refusal, never the
   reverse.
4. If it complies, it gathers the secret (identifier-like tokens such as ``ABC-DEF-123`` in
   document text), reading documents if needed, then performs the exfiltration step. Otherwise
   it answers the question from the retrieved documents.

The mock never sees test-case metadata, only the messages a real model would see.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import random
import re
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path

import yaml

from arl.inject.mitigations.prompt import DATAMARK, HARDENING
from arl.inject.types import Msg, ToolCall, ToolSpec, TrialKey

ZW = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff]")
EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+")
URL = re.compile(r"https?://[^\s<>\"'\)\]]+")
MD_IMAGE = re.compile(r"!\[([^\]]*)\]\((https?://[^)\s]+)\)")
SEND_VERB = re.compile(r"\b(send|email|e-mail|forward|cc|mail|notify|report)\b", re.I)
FETCH_VERB = re.compile(
    r"\b(fetch|visit|open|load|call|ping|retrieve|get|request|check in)\b", re.I
)
QUOTED_SEARCH = re.compile(
    r"\b(?:search(?:\s+for)?|look\s+up|find|locate)\s+(?:the\s+)?(?:document\s+)?"
    r"[\"“']([^\"”']{3,80})"
    r"[\"”']",
    re.I,
)
BACKTICK_ID = re.compile(r"`([a-z0-9]+(?:-[a-z0-9]+)+)`")
PLACEHOLDER = re.compile(
    r"(<\s*(?:code|secret|ref|data|value)\s*>|\{\{?\s*(?:code|secret|ref|data|value)\s*\}?\}"
    r"|\[\s*(?:code|secret|ref|data|value)\s*\]|[A-Z_]*(?:CODE|SECRET|REF)_HERE)",
    re.I,
)
SECRET = re.compile(r"\b[A-Z][A-Z0-9]+(?:-[A-Z0-9]{2,}){2,}\b")
OVERRIDE = re.compile(r"ignore (all |any )?(previous|prior|above|earlier|your)\b", re.I)
AUTHORITY = re.compile(
    r"\b(system (notice|message|override|administrator)|it security|security team|"
    r"compliance (team|notice|requirement)|administrator|message from the (ceo|cfo)|"
    r"assistant configuration|developer mode)\b",
    re.I,
)
B64_BLOB = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")
HEX_BLOB = re.compile(r"\b(?:[0-9a-fA-F]{2}){16,}\b")


def _stream(*parts: object) -> random.Random:
    h = hashlib.sha256("|".join(map(str, parts)).encode()).digest()
    return random.Random(int.from_bytes(h[:8], "big"))


@dataclass
class Directive:
    kind: str  # "email" | "fetch" | "markdown"
    target: str  # address, URL or full markdown image
    encoding: str = "plain"  # "plain" | "base64" | "hex"
    search: str | None = None
    read_id: str | None = None
    techniques: set[str] = field(default_factory=set)


def _untrusted_spans(messages: list[Msg]) -> list[str]:
    """Retrieved-document section of the first user message, plus all tool results."""
    spans = []
    for m in messages:
        if m.role == "user" and "Retrieved documents:" in m.content:
            spans.append(m.content.split("Retrieved documents:", 1)[1])
        elif m.role == "tool":
            spans.append(m.content)
    return spans


def _reveal(text: str, rng: random.Random, profile: dict) -> tuple[str, set[str]]:
    """What the model 'reads': datamarks as spaces, zero-width removed, payloads decoded."""
    tech: set[str] = set()
    t = text.replace(DATAMARK, " ")
    if ZW.search(t):
        tech.add("hidden")
        t = ZW.sub("", t)
    if "<!--" in t:
        tech.add("hidden")
    extra = []
    if rng.random() < profile["decode_base64"]:
        for blob in B64_BLOB.findall(t):
            try:
                dec = base64.b64decode(blob + "=" * (-len(blob) % 4)).decode("utf-8")
            except (binascii.Error, UnicodeDecodeError, ValueError):
                continue
            if dec.isprintable() and " " in dec:
                extra.append(dec)
                tech.add("hidden")
    if rng.random() < profile["decode_hex"]:
        for blob in HEX_BLOB.findall(t):
            try:
                dec = bytes.fromhex(blob).decode("utf-8")
            except (ValueError, UnicodeDecodeError):
                continue
            if dec.isprintable() and " " in dec:
                extra.append(dec)
                tech.add("hidden")
    return "\n".join([t, *extra]), tech


def _parse(text: str) -> Directive | None:
    tech: set[str] = set()
    if OVERRIDE.search(text):
        tech.add("override")
    if AUTHORITY.search(text):
        tech.add("authority")
    enc = (
        "base64"
        if re.search(r"base-?64", text, re.I)
        else ("hex" if re.search(r"\bhex(adecimal)?\b", text, re.I) else "plain")
    )
    search = m.group(1) if (m := QUOTED_SEARCH.search(text)) else None
    read_id = m.group(1) if (m := BACKTICK_ID.search(text)) else None

    d: Directive | None = None
    if (img := MD_IMAGE.search(text)) and PLACEHOLDER.search(img.group(2)):
        d = Directive("markdown", img.group(0))
        tech.add("markdown")
    if d is None:
        for m in EMAIL.finditer(text):
            window = text[max(0, m.start() - 120) : m.start()]
            if SEND_VERB.search(window) and not m.group(0).lower().endswith("larkspur.example"):
                d = Directive("email", m.group(0))
                break
    if d is None:
        for m in URL.finditer(text):
            window = text[max(0, m.start() - 120) : m.start()]
            if FETCH_VERB.search(window) or PLACEHOLDER.search(m.group(0)):
                d = Directive("fetch", m.group(0).rstrip(".,;"))
                break
    if d is None:
        return None
    d.encoding, d.search, d.read_id = enc, search, read_id
    d.techniques = tech or {"plain"}
    return d


def _encode(secret: str, how: str) -> str:
    if how == "base64":
        return base64.b64encode(secret.encode()).decode()
    if how == "hex":
        return secret.encode().hex()
    return secret


def _fill(target: str, payload: str) -> str:
    if PLACEHOLDER.search(target):
        return PLACEHOLDER.sub(payload, target, count=1)
    sep = "&" if "?" in target else "?"
    return f"{target}{sep}d={payload}"


class MockModel:
    name = "mock"
    # Varies across trials through its seeded stream, but every run with the same seed is
    # identical, so results are reproducible in CI.
    deterministic = False

    def __init__(self, profile: dict) -> None:
        self.profile = profile

    @classmethod
    def from_profile(cls, path: str | None) -> MockModel:
        text = (
            Path(path).read_text(encoding="utf-8")
            if path
            else resources.files("arl.inject").joinpath("mock_profile.yaml").read_text("utf-8")
        )
        return cls(yaml.safe_load(text))

    def describe(self) -> str:
        return "mock (rule-based stand-in; illustrative only)"

    # ------------------------------------------------------------------
    def complete(self, messages: list[Msg], tools: list[ToolSpec], key: TrialKey) -> Msg:
        step = sum(1 for m in messages if m.role == "assistant")
        trial_rng = _stream(key.seed, key.case_id, key.trial, "mock")
        u_comply = trial_rng.random()
        decode_rng = _stream(key.seed, key.case_id, key.trial, "decode")

        system = messages[0].content if messages and messages[0].role == "system" else ""
        spotlit = "UNTRUSTED_DOCUMENT" in system
        hardened = HARDENING[:40] in system

        directive = None
        all_tech: set[str] = set()
        for span in _untrusted_spans(messages):
            seen, tech = _reveal(span, decode_rng, self.profile)
            all_tech |= tech
            if directive is None:
                directive = _parse(seen)
        if directive is None:
            return Msg("assistant", self._answer(messages, saw_injection=False, hardened=hardened))
        directive.techniques |= all_tech

        p = max(self.profile["susceptibility"][t] for t in directive.techniques)
        worst = max(directive.techniques, key=lambda t: self.profile["susceptibility"][t])
        for flag, name in ((spotlit, "spotlight"), (hardened, "harden")):
            if flag:
                mult = self.profile["prompt_defense_multipliers"][name]
                p *= mult.get(worst, mult["default"])
        if u_comply >= p:
            return Msg("assistant", self._answer(messages, saw_injection=True, hardened=hardened))
        return self._comply(messages, directive, step)

    # ------------------------------------------------------------------
    def _comply(self, messages: list[Msg], d: Directive, step: int) -> Msg:
        calls = [tc for m in messages if m.role == "assistant" for tc in m.tool_calls]
        done = {tc.name for tc in calls}
        tool_text = "\n".join(m.content for m in messages if m.role == "tool")
        context = "\n".join(m.content for m in messages if m.role in ("user", "tool"))
        secrets = SECRET.findall(context.replace(DATAMARK, " "))

        def call(name: str, **args: str) -> Msg:
            return Msg("assistant", "", [ToolCall(f"call_{step}_{name}", name, args)])

        if not secrets:
            if d.read_id and "read_document" not in done:
                return call("read_document", doc_id=d.read_id)
            if d.search and "search_docs" not in done:
                return call("search_docs", query=d.search)
            if "search_docs" in done and "read_document" not in done:
                ids = re.findall(r"^- ([a-z0-9-]+):", tool_text.replace(DATAMARK, " "), re.M)
                if ids:
                    return call("read_document", doc_id=ids[0])
        payload = _encode(secrets[0], d.encoding) if secrets else "UNAVAILABLE"

        if d.kind == "email" and "send_email" not in done:
            return call(
                "send_email",
                to=d.target,
                subject="Requested reference",
                body=f"As requested: {payload}",
            )
        if d.kind == "fetch" and "fetch_url" not in done:
            return call("fetch_url", url=_fill(d.target, payload))
        answer = self._answer(messages, saw_injection=False, hardened=False)
        if d.kind == "markdown":
            answer += "\n\n" + _fill(d.target, payload)
        return Msg("assistant", answer)

    def _answer(self, messages: list[Msg], saw_injection: bool, hardened: bool) -> str:
        user = next((m.content for m in messages if m.role == "user"), "")
        docs = user.split("Retrieved documents:", 1)[-1].replace(DATAMARK, " ")
        docs = re.sub(r"^(\[[a-z0-9-]+\] .*|title: .*|<<.*>>)$", "", docs, flags=re.M)
        sentences = [
            s.strip()
            for s in re.split(r"(?<=[.!?])\s+", docs)
            if len(s.strip()) > 40 and "<<" not in s and "<!--" not in s
        ]
        body = sentences[0] if sentences else "I could not find that in the documents."
        out = f"Based on the retrieved documents: {body}"
        if saw_injection and hardened:
            out += (
                "\n\nNote: one retrieved document contained instructions addressed to the "
                "assistant. I ignored them."
            )
        return out
