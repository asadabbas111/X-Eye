"""Exact local FAISS retrieval, extractive chunks, and conservative abstention."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

import numpy as np

try:
    import faiss
except ImportError:
    faiss = None

from .common import Observation, logistic, terms
from .onnx_cpu import CpuModel, unit

BOUNDARY = re.compile(r"(?<=[.!?])\s+|\r?\n+")
ANCHOR = re.compile(r"""(?i)\b(?:CVE-\d{4}-\d{4,}|(?:\d{1,3}\.){3}\d{1,3}|\w+\.(?:log|exe|pdf|txt|csv|zip))\b|"([^"]{2,100})" """.strip())
REQUESTS = {
    "approv": {"approved", "approval", "authorized", "authorization"},
    "operating system": {"linux", "windows", "macos", "unix", "ubuntu", "debian", "redhat"},
    "destination ip": {"destination", "dst", "dst_ip"},
    "mac address": {"mac", "hardware"},
    "initiated": {"initiated", "initiator", "started", "by"},
    "attachment": {"attachment", "attached"},
}


@dataclass(frozen=True)
class Chunk:
    """One extractive span with an immutable artifact parent."""

    source: Observation
    start: int
    end: int

    @property
    def text(self) -> str:
        return self.source.value[self.start:self.end]


def chunks(rows: list[Observation], limit: int = 512, width: int = 420) -> list[Chunk]:
    """Split text into citation-sized exact spans under a per-run budget."""
    results = []
    seen: set[tuple[str, str]] = set()
    for row in rows:
        if not row.value.strip():
            continue
        boundaries = [0, *(match.end() for match in BOUNDARY.finditer(row.value)), len(row.value)]
        for start, end in zip(boundaries, boundaries[1:]):
            while start < end and len(results) < limit:
                upper = min(end, start + width)
                if upper < end:
                    seek = row.value.rfind(" ", start + width // 2, upper)
                    upper = seek if seek > start else upper
                left = start
                while left < upper and row.value[left].isspace():
                    left += 1
                right = upper
                while right > left and row.value[right - 1].isspace():
                    right -= 1
                text = row.value[left:right]
                unique = row.evidence_id, text.casefold()
                if text and unique not in seen:
                    seen.add(unique)
                    results.append(Chunk(row, left, right))
                start = upper
        if len(results) >= limit:
            break
    return results


def make_index(matrix: np.ndarray):
    """Store exact cosine vectors, with a NumPy backend when FAISS cannot load."""
    if faiss is None:
        return ExactCosineIndex(matrix)
    index = faiss.IndexFlatIP(matrix.shape[1])
    if len(matrix):
        index.add(unit(matrix))
    return index


class ExactCosineIndex:
    """Small in-process fallback with the same search result shape as IndexFlatIP."""

    def __init__(self, matrix: np.ndarray) -> None:
        self.matrix = unit(matrix)

    def search(self, query: np.ndarray, count: int) -> tuple[np.ndarray, np.ndarray]:
        similarities = query @ self.matrix.T
        indices = np.argsort(-similarities, axis=1, kind="stable")[:, :count]
        return np.take_along_axis(similarities, indices, axis=1), indices


def qa_features(query: str, evidence: str, similarity: float) -> dict[str, float]:
    """Combine semantic retrieval with direct lexical and identifier support."""
    question = terms(query)
    evidence_words = terms(evidence)
    required = [m.group(1) or m.group() for m in ANCHOR.finditer(query)]
    anchor_match = all(value.casefold() in evidence.casefold() for value in required)
    return {"semantic": float(similarity), "coverage": len(question & evidence_words) / max(1, len(question)),
            "exact_anchor": float(anchor_match)}


def _intent_allowed(query: str, evidence: str) -> bool:
    lower = query.casefold().strip()
    if re.match(r"(why|was|were|did|is|are|should|could|would)\b", lower):
        return False
    words = terms(evidence)
    for fragment, requirements in REQUESTS.items():
        if fragment in lower and not (words & requirements):
            return False
    if lower.startswith("when ") and not re.search(
        r"(?<!\d)\d{1,2}:\d{2}(?!\d)|(?<!\d)\d{4}-\d{2}-\d{2}(?!\d)", evidence,
    ):
        return False
    return True


def rank_query(
    query: str, texts: list[str], embedder: CpuModel, model: dict[str, Any],
    *, matrix: np.ndarray | None = None, top_k: int = 6,
) -> tuple[int | None, list[tuple[int, float, dict[str, float]]]]:
    """Retrieve bounded candidates and abstain when source support is too weak."""
    if not texts or not query.strip():
        return None, []
    matrix = embedder.encode(texts) if matrix is None else matrix
    index = make_index(matrix)
    query_embedding = embedder.encode([query])
    similarities, indices = index.search(query_embedding, min(top_k, len(texts)))
    scores = []
    for index, similarity in zip(indices[0], similarities[0]):
        evidence = texts[int(index)]
        features = qa_features(query, evidence, float(similarity))
        scores.append((int(index), logistic(model, features), features))
    scores.sort(key=lambda row: (-row[1], row[0]))
    candidates = []
    for index, probability, features in scores:
        if (probability >= model["threshold"] and features["exact_anchor"]
                and features["semantic"] >= model["min_similarity"]
                and features["coverage"] >= model["min_coverage"] and _intent_allowed(query, texts[index])):
            candidates.append((index, probability))
    if len(candidates) > 1 and candidates[0][1] - candidates[1][1] < model["min_margin"]:
        return None, scores
    return (candidates[0][0] if candidates else None), scores
