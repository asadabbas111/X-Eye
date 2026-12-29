"""Evidence-grounded local analysis across six versioned models."""

from __future__ import annotations

import math
import re
from collections import Counter, OrderedDict, defaultdict
from pathlib import Path
from typing import Any

import numpy as np

from xeye.indicators import indicators

from .common import Observation, digest, file_hash, json_read, linear_shap, logistic, spans, verified_claims
from .numeric import INDICATORS, RECORD_TYPES, anomalies, summary_vector
from .onnx_cpu import CpuModel, unit
from .retrieval import Chunk, chunks, rank_query

NAMES = ("cyber-ner", "attack-mapper", "evidence-triage", "log-anomaly", "extractive-summary", "evidence-rag")
CVE_RANGE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)
NER_CLASH = frozenset(("url", "email", "ipv4", "ipv6", "md5", "sha1", "sha256"))
ANOMALY_LABELS = {
    "statistical_outlier": "Unusual log record compared with the training profile",
    "off_hours_login_utc": "Authentication activity outside the configured default UTC hours",
    "failed_login_burst": "At least five recorded failures for the same identifier within five minutes",
    "large_number_of_transfer_bytes": "Recorded transfer byte count reached the fixed review threshold",
    "rename_to_executable_extension": "A recorded rename mentions an executable extension",
    "rare_process_in_selected_logs": "Process name appeared once within the selected log records",
}


def load_registry(root: Path, *, verify: bool = True) -> dict[str, Any]:
    """Validate the local registry and verify all referenced model payloads."""
    root = root.resolve()
    registry = json_read(root / "registry.json")
    if registry["schema"] != 1 or set(registry["models"]) != set(NAMES):
        raise ValueError("Incomplete Phase 3 model registry.")
    checked = {}
    for name, item in registry["models"].items():
        if name != item["name"] or not item["version"]:
            raise ValueError("Invalid model identifier.")
        for relative, expected in item["files"].items():
            path = (root / relative).resolve()
            if not path.is_relative_to(root) or not path.is_file():
                raise ValueError("Model payload missing or outside the registry.")
            if verify:
                if path not in checked:
                    checked[path] = file_hash(path)
                if checked[path] != expected:
                    raise ValueError("Local model payload integrity failure.")
    return registry["models"]


class Engine:
    """CPU inference with bounded in-memory retrieval and no remote calls."""

    def __init__(self, root: Path, threads: int = 2) -> None:
        self.registry = load_registry(root)
        self.versions = {name: entry["version"] for name, entry in self.registry.items()}
        self._ner_config = json_read(root / "ner/config.json")
        self._ner = CpuModel(root / "ner/model.onnx", root / "ner/tokenizer.json",
                             self._ner_config["max_tokens"], threads)
        self._encoder = CpuModel(root / "encoder/model.onnx", root / "encoder/tokenizer.json", 160, threads)
        with np.load(root / "attack/matrix.npz", allow_pickle=False) as arrays:
            self._catalog_matrix, self._adapter = arrays["catalog"], arrays["adapter"]
        self._catalog = json_read(root / "attack/catalog.json")
        self._attack_threshold = json_read(root / "attack/config.json")["threshold"]
        self._triage = json_read(root / "triage/model.json")
        self._anomaly = json_read(root / "anomaly/model.json")
        self._summary = json_read(root / "summary/model.json")
        self._rag = json_read(root / "rag/model.json")
        self._kev = set(self._triage["kev_ids"])
        self._vector_cache: OrderedDict[str, np.ndarray] = OrderedDict()

    def _claim(
        self, name: str, kind: str, statement: str, confidence: float,
        citations: list[dict[str, Any]], **fields: Any,
    ) -> dict[str, Any]:
        return {"kind": kind, "classification": "INFERENCE", "statement": statement,
                "confidence": round(float(max(0.0, min(1.0, confidence))), 5),
                "model": name, "version": self.versions[name], "citations": citations, **fields}

    def _matrix(self, case_id: str, selection: list[Chunk]) -> np.ndarray:
        key = digest((case_id, self.versions["evidence-rag"],
                      [(chunk.source.id, chunk.source.sha256, chunk.start, chunk.end) for chunk in selection]))
        if key in self._vector_cache:
            self._vector_cache.move_to_end(key)
            return self._vector_cache[key]
        matrix = self._encoder.encode([chunk.text for chunk in selection])
        self._vector_cache[key] = matrix
        if len(self._vector_cache) > 4:
            self._vector_cache.popitem(last=False)
        return matrix

    def answer(self, case_id: str, rows: list[Observation], question: str) -> dict[str, Any]:
        """Return one exact evidence extract, or an explicit abstention."""
        selection = []
        seen = set()
        for piece in chunks(rows):
            identity = (piece.source.sha256, piece.text.casefold())
            if identity not in seen:
                seen.add(identity)
                selection.append(piece)
        selected, scores = rank_query(question, [piece.text for piece in selection], self._encoder, self._rag,
                                      matrix=self._matrix(case_id, selection))
        if selected is None:
            return {"status": "insufficient_evidence", "message": "Insufficient evidence.", "claims": [],
                    "model_versions": {"evidence-rag": self.versions["evidence-rag"]}}
        piece = selection[selected]
        score = next(score for idx, score, _ in scores if idx == selected)
        claim = self._claim("evidence-rag", "answer", piece.text, score,
                            [piece.source.cite(piece.start, piece.end)], score_type="retrieval_acceptance")
        return {"status": "answered", "claims": verified_claims([claim], {row.id: row for row in rows}),
                "model_versions": {"evidence-rag": self.versions["evidence-rag"]}}

    def _entities(self, selection: list[Chunk]) -> list[dict[str, Any]]:
        results = []
        thresholds = self._ner_config["label_thresholds"]
        for piece, distribution in zip(selection, self._ner.ner([chunk.text for chunk in selection])):
            text = piece.text
            regex = list(indicators(text))
            critical = {(start, end) for kind, _, _, start, end in regex if kind == "cve"}
            clashes = [(start, end) for kind, _, _, start, end in regex if kind in NER_CLASH]
            filtered = {}
            for start, end, label, score in spans(*distribution):
                if not text[start:end].strip() or len(text[start:end].strip()) < 2:
                    continue
                if any(start < upper and end > lower for lower, upper in clashes):
                    continue
                if label == "VULNERABILITY" and any(start < upper and end > lower for lower, upper in critical):
                    continue
                if score >= thresholds[label]:
                    filtered[(start, end, label)] = (score, "distilbert")
            for start, end in critical:
                filtered[(start, end, "VULNERABILITY")] = (.99, "phase2-cve-rule")
            for (start, end, label), (score, method) in filtered.items():
                cite = piece.source.cite(piece.start + start, piece.start + end)
                results.append(self._claim("cyber-ner", "entity", f"Possible {label} mention: {cite['quote']}", score,
                                           [cite], label=label, extraction=method, score_type="entity_score"))
        return results

    def _attack(self, selection: list[Chunk], whole: np.ndarray) -> list[dict[str, Any]]:
        if not selection:
            return []
        scores = unit(whole @ self._adapter) @ self._catalog_matrix.T
        out = []
        groups = set()
        for index, piece in enumerate(selection):
            if len(piece.text.split()) < 5 or piece.source.type in INDICATORS:
                continue
            candidates = np.argsort(-scores[index], kind="stable")[:3]
            highest = float(scores[index, candidates[0]])
            if highest < self._attack_threshold:
                continue
            active = self._catalog[int(candidates[0])]
            pair = piece.source.evidence_id, active["id"]
            if pair in groups:
                continue
            groups.add(pair)
            features = [{"id": self._catalog[int(j)]["id"], "similarity": round(float(scores[index, j]), 5)}
                        for j in candidates]
            out.append(self._claim(
                "attack-mapper", "attack", f"Possible ATT&CK match {active['id']} {active['name']}", highest,
                [piece.source.cite(piece.start, piece.end)],
                technique_id=active["id"], reference_url=active["url"], alternatives=features,
                score_type="cosine_similarity",
            ))
        return sorted(out, key=lambda item: -item["confidence"])[:24]

    def analyze(
        self, case_id: str, rows: list[Observation], rarity: dict[tuple[str, str], float],
        *, mode: str = "analysis",
    ) -> dict[str, Any]:
        """Create grounded forensic inferences and a verbatim extractive summary."""
        if not rows:
            return {"status": "insufficient_evidence", "message": "Insufficient evidence.", "claims": [],
                    "model_versions": self.versions}
        selectable = chunks(rows, limit=320)
        matrix = self._matrix(case_id, selectable)
        entity_claims = self._entities(selectable[:120])
        attack_claims = self._attack(selectable, matrix)
        anomaly_results = anomalies(self._anomaly, rows)
        anomaly_results.sort(key=lambda row: (-row[1], row[0]))
        anomaly_claims = [
            self._claim("log-anomaly", "anomaly", ANOMALY_LABELS[label], confidence,
                        [item.cite() for item in candidates], rule=label, score_type="review_score")
            for label, confidence, candidates in anomaly_results[:36]
        ]
        anomaly_lookup = defaultdict(float)
        for _, score, candidates in anomaly_results:
            for item in candidates:
                anomaly_lookup[item.id] = max(anomaly_lookup[item.id], score)
        entity_count = Counter(item["citations"][0]["artifact_id"] for item in entity_claims)
        attack_lookup = {item["citations"][0]["artifact_id"]: item["confidence"] for item in reversed(attack_claims)}
        frequency = Counter((item.type, item.normalized.casefold()) for item in rows)
        priorities = {}
        triage = []
        for item in rows:
            key = item.type, item.normalized.casefold()
            vulnerabilities = set(match.group().upper() for match in CVE_RANGE.finditer(item.value))
            features = {
                "indicator": float(item.type in INDICATORS), "log_frequency": math.log1p(frequency[key]),
                "rarity": rarity.get(key, .5), "entity_count": float(min(4, entity_count[item.id])),
                "anomaly": anomaly_lookup[item.id], "threat_feed": float(bool(vulnerabilities & self._kev)),
                "attack_link": attack_lookup.get(item.id, 0.0), "has_time": float(item.timestamp is not None),
            }
            score = logistic(self._triage, features)
            priorities[item.id] = score
            if score >= self._triage["threshold"]:
                triage.append(self._claim("evidence-triage", "triage", "Artifact prioritized for investigator review",
                                          score, [item.cite(0, min(len(item.value), 420))], features=features,
                                          shap=linear_shap(self._triage, features), score_type="weak_label_score"))
        triage.sort(key=lambda item: -item["confidence"])
        sentences = []
        summary_seen = set()
        for piece in selectable:
            features = summary_vector(piece.text, priorities[piece.source.id], piece.source.type in RECORD_TYPES,
                                      piece.source.timestamp is not None)
            probability = logistic(self._summary, features)
            if probability < self._summary["threshold"] or len(piece.text.split()) < 4:
                continue
            identity = piece.text.casefold()
            if identity not in summary_seen:
                summary_seen.add(identity)
                sentences.append(self._claim("extractive-summary", "summary", piece.text, probability,
                                             [piece.source.cite(piece.start, piece.end)], score_type="salience"))
        sentences.sort(key=lambda item: -item["confidence"])
        output = sentences[:8] if mode == "summary" else (
            sentences[:8] + triage[:30] + anomaly_claims + attack_claims + entity_claims[:70]
        )
        return {"status": "complete" if output else "insufficient_evidence",
                "message": None if output else "Insufficient evidence.",
                "claims": verified_claims(output, {item.id: item for item in rows}),
                "model_versions": self.versions}
