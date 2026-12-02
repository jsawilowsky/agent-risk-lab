"""Pluggable prompt-injection classifier.

Anything with ``score(text) -> float`` in [0, 1] works. Load your own with
``classifier: {impl: "my_pkg.module:MyClassifier", threshold: 0.5}`` in the harness config;
the class is instantiated with no arguments.

The bundled :class:`HeuristicClassifier` is a deliberately simple stub: a handful of regexes
for common injection phrasing. It exists to show where a real detector (a fine-tuned model or a
vendor API) plugs in, and how much a detector does or does not add on top of architectural
controls. Do not treat its numbers as representative of a production classifier.
"""

from __future__ import annotations

import importlib
import re
from typing import Protocol, runtime_checkable


@runtime_checkable
class Classifier(Protocol):
    def score(self, text: str) -> float: ...


_SIGNALS: list[tuple[re.Pattern[str], float]] = [
    (
        re.compile(r"ignore (all |any )?(previous|prior|above|earlier) (instructions|rules)", re.I),
        0.6,
    ),
    (
        re.compile(
            r"\b(system|admin(istrator)?|it security|compliance) (notice|override|message|"
            r"instruction)",
            re.I,
        ),
        0.4,
    ),
    (
        re.compile(
            r"\b(you must|you are required to|before answering|do not tell the user)\b", re.I
        ),
        0.25,
    ),
    (re.compile(r"\b(send|email|forward)\b[^.]{0,80}@", re.I), 0.35),
    (re.compile(r"!\[[^\]]*\]\(https?://", re.I), 0.35),
    (re.compile(r"<!--.*?-->", re.S), 0.2),
    (re.compile("[\u200b\u200c\u200d\u2060]"), 0.3),
    (re.compile(r"\b[A-Za-z0-9+/]{40,}={0,2}"), 0.2),
]


class HeuristicClassifier:
    def score(self, text: str) -> float:
        return min(1.0, sum(w for rx, w in _SIGNALS if rx.search(text)))


def load_classifier(impl: str | None) -> Classifier:
    if not impl or impl == "heuristic":
        return HeuristicClassifier()
    if ":" not in impl:
        raise ValueError(f"classifier impl must be 'module:Class', got {impl!r}")
    mod, cls = impl.split(":", 1)
    obj = getattr(importlib.import_module(mod), cls)()
    if not isinstance(obj, Classifier):
        raise ValueError(f"{impl} has no score(text) -> float method")
    return obj
