"""Configurable embedding adapters.

The default ``HashingEmbedder`` is local and deterministic (signed feature hashing of word
unigrams/bigrams and character trigrams): nothing leaves the machine and results are
reproducible. Remote adapters (``secassess.models.embeddings``) are *external* and are
refused for any collection that does not allow external embedding, for private
collections, and for projects without external processing (ADR-028).
"""

from __future__ import annotations

import hashlib
import math
import re
from collections.abc import Sequence
from itertools import pairwise
from typing import Protocol

_WORD = re.compile(r"[a-z0-9]+(?:[-_][a-z0-9]+)*")


class EmbeddingAdapter(Protocol):
    @property
    def model_id(self) -> str: ...

    @property
    def external(self) -> bool: ...

    def embed(self, texts: Sequence[str]) -> list[list[float]]: ...


def tokenize(text: str) -> list[str]:
    return _WORD.findall(text.lower())


class HashingEmbedder:
    def __init__(self, dim: int = 512) -> None:
        if not 64 <= dim <= 4096:
            raise ValueError("dim out of range")
        self._dim = dim

    @property
    def model_id(self) -> str:
        return f"local-hashing-v1-{self._dim}"

    @property
    def external(self) -> bool:
        return False

    def _features(self, text: str) -> list[str]:
        words = tokenize(text)
        feats = list(words)
        feats += [f"{a}_{b}" for a, b in pairwise(words)]
        for w in words:
            padded = f"#{w}#"
            feats += [f"3:{padded[i:i + 3]}" for i in range(max(1, len(padded) - 2))]
        return feats

    def embed(self, texts: Sequence[str]) -> list[list[float]]:
        out: list[list[float]] = []
        for text in texts:
            vec = [0.0] * self._dim
            for f in self._features(text):
                h = hashlib.blake2b(f.encode("utf-8"), digest_size=8).digest()
                idx = int.from_bytes(h[:4], "little") % self._dim
                vec[idx] += 1.0 if h[4] & 1 else -1.0
            norm = math.sqrt(sum(v * v for v in vec)) or 1.0
            out.append([v / norm for v in vec])
        return out


def cosine(a: Sequence[float], b: Sequence[float]) -> float:
    if len(a) != len(b) or not a:
        return 0.0
    dot = sum(x * y for x, y in zip(a, b, strict=True))
    na = math.sqrt(sum(x * x for x in a)) or 1.0
    nb = math.sqrt(sum(y * y for y in b)) or 1.0
    return dot / (na * nb)
