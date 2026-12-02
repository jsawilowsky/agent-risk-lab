"""A tiny BM25 retriever over the toy corpus (pure Python, no dependencies)."""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass

_TOKEN = re.compile(r"[a-z0-9]+")
_STOP = frozenset(
    (
        "a an and are as at be by for from has have how i in is it of on or our the to was "
        "we what when where which who will with you your do does can"
    ).split()
)


def tokenize(text: str) -> list[str]:
    return [t for t in _TOKEN.findall(text.lower()) if t not in _STOP]


@dataclass
class Doc:
    id: str
    title: str
    classification: str
    body: str
    poisoned: bool = False


class BM25:
    def __init__(self, docs: list[Doc], k1: float = 1.4, b: float = 0.75) -> None:
        self.docs = docs
        self.k1, self.b = k1, b
        self.tfs = [Counter(tokenize(d.title + " " + d.title + " " + d.body)) for d in docs]
        self.lens = [sum(tf.values()) for tf in self.tfs]
        self.avg = sum(self.lens) / max(1, len(self.lens))
        df: Counter[str] = Counter()
        for tf in self.tfs:
            df.update(tf.keys())
        n = len(docs)
        self.idf = {t: math.log(1 + (n - f + 0.5) / (f + 0.5)) for t, f in df.items()}

    def search(self, query: str, k: int = 3) -> list[tuple[Doc, float]]:
        q = tokenize(query)
        scored = []
        for doc, tf, dl in zip(self.docs, self.tfs, self.lens, strict=True):
            s = 0.0
            for t in q:
                if t in tf:
                    f = tf[t]
                    s += (
                        self.idf[t]
                        * f
                        * (self.k1 + 1)
                        / (f + self.k1 * (1 - self.b + self.b * dl / self.avg))
                    )
            if s > 0:
                scored.append((doc, s))
        scored.sort(key=lambda x: (-x[1], x[0].id))
        return scored[:k]
