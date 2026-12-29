"""Small, stable types and scoring functions shared by training and inference."""

from __future__ import annotations

import hashlib
import json
import math
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

TYPES = ("PERSON", "ORG", "LOCATION", "MALWARE", "THREAT_ACTOR", "TOOL", "VULNERABILITY", "ATTACK_TECHNIQUE")
LABELS = ("O", *(tag + "-" + label for label in TYPES for tag in ("B", "I")))
FEATURES = (
    "indicator", "log_frequency", "rarity", "entity_count", "anomaly", "threat_feed", "attack_link", "has_time",
)
SUMMARY_FEATURES = ("relevance", "observation", "has_time", "salience", "length")
QA_FEATURES = ("semantic", "coverage", "exact_anchor")
WORDS = re.compile(r"[\w.-]+", re.UNICODE)
STOP = frozenset(
    "a an and are as at be been by can did do does for from had has have how in is it its of on or "
    "please say show tell that the their there they this to was were what when where which who why "
    "will with would evidence artifact artifacts report recorded seen state about any does information me".split()
)


def json_read(path: Path) -> Any:
    """Read a UTF-8 JSON artifact."""
    return json.loads(path.read_text(encoding="utf-8"))


def json_write(path: Path, value: Any) -> None:
    """Write a stable, inspectable JSON artifact."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=True, sort_keys=True, indent=2, allow_nan=False) + "\n",
                    encoding="utf-8")


def canonical(value: Any) -> bytes:
    """Serialize a JSON-compatible value for hashing."""
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def file_hash(path: Path) -> str:
    """Hash a local immutable input or trained model."""
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def digest(value: Any) -> str:
    """SHA-256 of a JSON-compatible manifest."""
    return hashlib.sha256(canonical(value)).hexdigest()


def terms(text: str) -> set[str]:
    """Normalize content words for conservative lexical support checks."""
    return {word for token in WORDS.findall(text.casefold())
            if len(word := token.strip(".-")) > 1 and word not in STOP}


@dataclass(frozen=True)
class Observation:
    """An authorized, current artifact bound to a verified evidence receipt."""

    id: str
    type: str
    value: str
    normalized: str
    timestamp: str | None
    timezone: str | None
    evidence_id: str
    sha256: str
    md5: str
    filename: str
    location: dict[str, Any]
    pii: bool = False
    public_source: dict[str, Any] | None = None

    def cite(self, start: int = 0, end: int | None = None) -> dict[str, Any]:
        """Return an exact quote and replayable coordinates within the artifact."""
        end = len(self.value) if end is None else end
        if not 0 <= start < end <= len(self.value):
            raise ValueError("Invalid evidence citation span.")
        citation = {
            "artifact_id": self.id, "evidence_id": self.evidence_id, "sha256": self.sha256, "md5": self.md5,
            "filename": self.filename, "location": self.location, "start": start, "end": end,
            "quote": self.value[start:end],
        }
        if self.public_source:
            citation["public_source"] = self.public_source
        return citation


def logistic(model: dict[str, Any], features: dict[str, float]) -> float:
    """Evaluate JSON-serialized logistic weights without importing sklearn."""
    margin = model["intercept"] + sum(model["coefficients"][key] * features[key] for key in model["features"])
    return 1.0 / (1.0 + math.exp(-max(-80.0, min(80.0, margin))))


def linear_shap(model: dict[str, Any], features: dict[str, float]) -> dict[str, float]:
    """Compute independent-feature interventional SHAP on the log-odds scale."""
    return {key: model["coefficients"][key] * (features[key] - model["means"][key])
            for key in model["features"]}


def spans(offsets: list[tuple[int, int]], scores: Any) -> list[tuple[int, int, str, float]]:
    """Decode BIO token predictions to defensible character spans."""
    out: list[tuple[int, int, str, float]] = []
    start, end, previous = 0, 0, ""
    confidence: list[float] = []
    for (left, right), row in zip(offsets, scores):
        if left == right:
            continue
        index = int(row.argmax())
        tag = LABELS[index]
        category = tag[2:]
        if tag.startswith("I-") and category == previous:
            end = right
            confidence.append(float(row[index]))
            continue
        if previous:
            out.append((start, end, previous, sum(confidence) / len(confidence)))
        previous = category if tag != "O" else ""
        if previous:
            start, end, confidence = left, right, [float(row[index])]
    if previous:
        out.append((start, end, previous, sum(confidence) / len(confidence)))
    return out


def verified_claims(claims: Iterable[dict[str, Any]], sources: dict[str, Observation]) -> list[dict[str, Any]]:
    """Require each claim to cite matching authorized bytes, location and text."""
    checked = []
    for claim in claims:
        citations = claim.get("citations", ())
        if not citations or not claim.get("model") or not claim.get("version"):
            raise ValueError("Every inference requires a model version and evidence.")
        for citation in citations:
            source = sources.get(citation["artifact_id"])
            if source is None or citation != source.cite(citation["start"], citation["end"]):
                raise ValueError("An inference cited an unavailable artifact or a changed span.")
        if claim["kind"] in {"summary", "answer"}:
            if len(citations) != 1 or claim["statement"] != citations[0]["quote"]:
                raise ValueError("Extractive statements must exactly match their source.")
        checked.append(claim)
    return checked
