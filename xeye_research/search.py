"""Offline planner, model-backed snapshot indexing, and hybrid case retrieval."""

from __future__ import annotations

import json
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np

from xeye.indicators import indicators
from xeye_ai.common import json_read, spans, terms
from xeye_ai.onnx_cpu import CpuModel
from xeye_ai.service import model_root

from .config import CREDIBILITY, WIKI_TOPICS
from .db import PublicDB
from .domain import PublicDoc, outbound_terms, read_snapshot, stamp, strip_sensitive

FTS_TOKEN = re.compile(r"\b[\w-]{2,65}\b", re.UNICODE)
TECHNIQUE = re.compile(r"(?i)\bT\d{4}(?:\.\d{3})?\b")
SHOWABLE = frozenset(("ipv4", "ipv6", "domain", "url", "sha256", "sha1", "md5", "cve", "registry_key"))
CASE_TYPES = frozenset(("incident", "report", "news", "advisory"))

_BRIEF_SIGNALS = (
    ("Reported impact", re.compile(r"\b(?:affected|impact(?:ed)?|disrupt(?:ed|ion)|exposed|stolen|losses|outage|compromised)\b", re.I)),
    ("Reported response", re.compile(r"\b(?:notifi(?:ed|cation)|disclosed|contain(?:ed|ment)|restored|investigat(?:ed|ion)|mitigat(?:ed|ion)|patched)\b", re.I)),
)


def case_brief(text: str) -> list[dict[str, str]]:
    """Organize exact sentences from the captured source into a short case brief."""
    sentences = [sentence.strip() for sentence in re.split(r"(?<=[.!?])\s+(?=[A-Z0-9])", text)]
    sentences = [sentence for sentence in sentences if 30 <= len(sentence) <= 450]
    if not sentences:
        return []
    overview = sentences[0]
    brief = [{"label": "What was reported", "excerpt": overview}]
    used = {overview}
    for label, signal in _BRIEF_SIGNALS:
        match = next((sentence for sentence in sentences if sentence not in used and signal.search(sentence)), None)
        if match:
            brief.append({"label": label, "excerpt": match})
            used.add(match)
    return brief


def _contains_term(text: str, value: str) -> bool:
    return re.search(r"(?<![\w-])" + re.escape(value.casefold()) + r"(?![\w-])", text.casefold()) is not None


class HybridSearch:
    """Reuse verified Phase 3 CPU models inside the offline process only."""

    def __init__(self, db: PublicDB, models: Path | None = None) -> None:
        self.db, self.models = db, models or model_root()
        self._lock = threading.Lock()
        self._embedder = self._ner = None
        self.version = ""
        self.ner_version = ""
        self.ner_config = {}

    def _load(self) -> None:
        if self._embedder is not None:
            return
        with self._lock:
            if self._embedder is not None:
                return
            from xeye_ai.engine import load_registry

            registry = load_registry(self.models)
            self.version = registry["evidence-rag"]["version"]
            self.ner_version = registry["cyber-ner"]["version"]
            self.ner_config = json_read(self.models / "ner/config.json")
            self._ner = CpuModel(self.models / "ner/model.onnx", self.models / "ner/tokenizer.json",
                                 self.ner_config["max_tokens"])
            self._embedder = CpuModel(self.models / "encoder/model.onnx", self.models / "encoder/tokenizer.json", 160)

    def encode(self, texts: list[str]) -> np.ndarray:
        self._load()
        return self._embedder.encode(texts)

    def entities(self, text: str) -> list[dict]:
        self._load()
        if not text:
            return []
        distribution = next(self._ner.ner([text]))
        result = []
        for start, end, kind, confidence in spans(*distribution):
            value = text[start:end].strip()
            if (len(value) < 2 or strip_sensitive(value) != value or kind == "PERSON"
                    or confidence < self.ner_config["label_thresholds"][kind]):
                continue
            result.append({"type": kind, "value": value, "start": start, "end": end,
                           "confidence": round(confidence, 4), "model": "cyber-ner", "version": self.ner_version,
                           "classification": "INFERENCE"})
        return result[:16]

    def plan(self, text: str) -> dict[str, Any]:
        """Plan bounded FTS keywords, IoCs, and TTP mentions without an LLM."""
        cleaned = strip_sensitive(" ".join(text.split()))[:850]
        importable = self.entities(cleaned)
        rules = [
            {"type": kind, "value": value, "normalized": normalized, "start": start, "end": end}
            for kind, value, normalized, start, end in indicators(cleaned) if kind in SHOWABLE and "[redacted" not in value
        ][:24]
        technique = list(dict.fromkeys(m.group().upper() for m in TECHNIQUE.finditer(cleaned)))
        anchors = [row["normalized"] for row in rules if row["type"] == "cve"] + technique
        for aliases, _, _ in WIKI_TOPICS:
            if any(_contains_term(cleaned, alias) for alias in aliases):
                anchors.extend(aliases)
        keywords = []
        for hint in [*(row["value"] for row in importable), *(row["normalized"] for row in rules), *technique, cleaned]:
            for token in FTS_TOKEN.findall(hint):
                folded = token.casefold()
                if folded not in keywords and ("-" in token or folded in terms(token)):
                    keywords.append(folded)
        expression = " OR ".join('"' + keyword + '"' for keyword in keywords[:24])
        return {"keywords": keywords[:24], "fts": expression, "semantic_query": cleaned,
                "entities": importable, "indicators": rules, "techniques": technique,
                "anchors": list(dict.fromkeys(anchors))}

    def online_topic(self, text: str) -> str:
        """Validate a separately approved public phrase before enqueuing it."""
        query = outbound_terms(text)
        self._load()
        distribution = next(self._ner.ner([query]))
        if any(kind == "PERSON" and score > .80 for _, _, kind, score in spans(*distribution)):
            raise ValueError("Use a public case, organization or threat-group name for connected lookup.")
        return query

    def index(self, path: Path) -> tuple[str, int]:
        """Verify and atomically index a source bundle in the offline database."""
        bundle, docs = read_snapshot(path, self.db.options.max_docs)
        if not bundle["portable"] and not self.db.options.noncommercial:
            raise ValueError("Local-only source bundle requires non-commercial mode.")
        self._load()
        with self.db.connect() as db:
            preexisting = db.execute("SELECT document_count FROM imported_snapshots WHERE id=?", (bundle["id"],)).fetchone()
            if preexisting and not self._different_encoder(db, bundle["id"]):
                return bundle["id"], preexisting["document_count"]
            cache = {row["content"]: row["vector"] for row in db.execute(
                "SELECT content,vector FROM public_vectors WHERE model_version=?", (self.version,),
            )}
        missing = {item.content_sha256: item.title + ". " + item.text[:1100] for item in docs
                   if item.content_sha256 not in cache}
        encoded = self.encode(list(missing.values()))
        cache.update({key: row.astype("<f4", copy=False).tobytes() for key, row in zip(missing, encoded)})
        with self.db.connect(write=True) as db:
            db.execute("INSERT OR IGNORE INTO imported_snapshots VALUES(?,?,?,?)",
                       (bundle["id"], bundle["created_at"], stamp(), len(docs)))
            db.executemany("INSERT OR IGNORE INTO public_vectors VALUES(?,?,?)",
                           [(key, self.version, cache[key]) for key in missing])
            for item in docs:
                db.execute("INSERT OR IGNORE INTO snapshot_members VALUES(?,?)", (bundle["id"], item.id))
                old = db.execute("SELECT rowid,model_version FROM public_docs WHERE doc_id=?", (item.id,)).fetchone()
                if old:
                    if old["model_version"] != self.version:
                        db.execute("UPDATE public_docs SET vector=?,model_version=? WHERE rowid=?",
                                   (cache[item.content_sha256], self.version, old["rowid"]))
                    continue
                latest = db.execute(
                    "SELECT rowid,doc_id,retrieved_at FROM public_docs WHERE source=? AND url=? AND active=1",
                    (item.source, item.url),
                ).fetchone()
                if latest and latest["doc_id"] == item.id:
                    continue
                active = not latest or (item.retrieved_at, item.id) > (latest["retrieved_at"], latest["doc_id"])
                if latest and active:
                    db.execute("UPDATE public_docs SET active=0 WHERE rowid=?", (latest["rowid"],))
                    db.execute("DELETE FROM public_fts WHERE rowid=?", (latest["rowid"],))
                entry = db.execute(
                    """INSERT OR IGNORE INTO public_docs(doc_id,source,url,category,retrieved_at,title,body,payload,
                           vector,model_version,active) VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                    (item.id, item.source, item.url, item.category, item.retrieved_at, item.title, item.text,
                     json.dumps(item.to_dict(), ensure_ascii=True, sort_keys=True), cache[item.content_sha256],
                     self.version, int(active)),
                )
                if entry.rowcount and active:
                    db.execute("INSERT INTO public_fts(rowid,title,body) VALUES(?,?,?)",
                               (entry.lastrowid, item.title, item.text))
            # A carried snapshot supplies source observations until a current connected check supersedes them.
            for source, row in bundle["statuses"].items():
                from .config import REGISTRY
                if source not in REGISTRY or not isinstance(row, dict):
                    continue
                db.execute("""INSERT OR IGNORE INTO source_status VALUES(?,?,?,?,?,?)""",
                           (source, str(row.get("state", "not_checked"))[:32], str(row.get("detail", ""))[:180],
                            str(row.get("robots", "unknown"))[:40], str(row.get("checked_at") or bundle["created_at"]),
                            int(row.get("records", 0))))
        return bundle["id"], len(docs)

    def _different_encoder(self, db, identity: str) -> bool:
        return db.execute("""SELECT 1 FROM snapshot_members s JOIN public_docs d ON d.doc_id=s.doc_id
                             WHERE s.snapshot_id=? AND d.active=1 AND d.model_version<>? LIMIT 1""",
                          (identity, self.version)).fetchone() is not None

    def serve_indexing(self, files: list[Path]) -> int:
        """Index portable files independently so a bad arrival leaves the good index available."""
        updated = 0
        self._load()
        for path in files:
            with self.db.connect() as db:
                if (db.execute("SELECT 1 FROM imported_snapshots WHERE id=?", (path.stem,)).fetchone()
                        and not self._different_encoder(db, path.stem)):
                    continue
            try:
                self.index(path)
            except (ValueError, KeyError, TypeError, OSError) as error:
                print(f"Skipped invalid public snapshot {path.name}: {type(error).__name__}", flush=True)
                continue
            updated += 1
        return updated

    def _rank_data(self, query: str, fts: str, cases_only: bool) -> tuple[list, dict, np.ndarray]:
        vector = self.encode([query])[0]
        with self.db.connect() as db:
            category = " AND category IN ('incident','report','news','advisory')" if cases_only else ""
            limited = db.execute(
                "SELECT rowid,payload,vector FROM public_docs WHERE active=1 AND model_version=?" + category +
                " AND (? OR json_extract(payload,'$.portable')=1) ORDER BY retrieved_at DESC,doc_id LIMIT ?",
                (self.version, self.db.options.noncommercial, self.db.options.max_docs),
            ).fetchall()
            lexical = [] if not fts else db.execute(
                """SELECT public_fts.rowid, bm25(public_fts,5,1) AS rank FROM public_fts
                   JOIN public_docs d ON d.rowid=public_fts.rowid WHERE public_fts MATCH ? AND d.active=1
                   AND d.model_version=? AND (? OR json_extract(d.payload,'$.portable')=1)""" +
                (" AND d.category IN ('incident','report','news','advisory')" if cases_only else "") +
                " ORDER BY rank LIMIT 80", (fts, self.version, self.db.options.noncommercial),
            ).fetchall()
        if not limited:
            return [], {}, np.empty(0, dtype=np.float32)
        matrix = np.stack([np.frombuffer(row["vector"], dtype="<f4") for row in limited])
        return [(row["rowid"], json.loads(row["payload"]), matrix[i]) for i, row in enumerate(limited)], {
            row["rowid"]: rank + 1 for rank, row in enumerate(lexical)
        }, matrix @ vector

    def search(self, text: str, limit: int = 10, *, cases_only: bool = True) -> dict:
        """Merge BM25 and cosine candidate ranks and deduplicate by URL and embedding."""
        plan = self.plan(text)
        rows, lexical, scores = self._rank_data(plan["semantic_query"], plan["fts"], cases_only)
        dense = {idx: rank + 1 for rank, idx in enumerate(np.argsort(-scores)[:95]) if scores[idx] >= .34}
        ranked = []
        for index, (rowid, doc, embedding) in enumerate(rows):
            rank = lexical.get(rowid)
            semantic = dense.get(index)
            if rank is None and semantic is None:
                continue
            proximity = (0.62 * (7 / (6 + rank)) if rank else 0) + (0.38 * (7 / (6 + semantic)) if semantic else 0)
            supports_anchor = not plan["anchors"] or any(
                _contains_term(doc["title"] + " " + doc["text"], value) for value in plan["anchors"]
            )
            if not supports_anchor:
                proximity *= .62
            fresh = self._freshness(doc["published_at"])
            outcome = proximity * CREDIBILITY[doc["credibility"]] * fresh
            ranked.append((outcome, index, rank))
        ranked.sort(key=lambda item: (-item[0], rows[item[1]][1]["url"]))
        output, accepted = [], []
        for score, idx, ranked_lexical in ranked:
            rowid, doc, embedding = rows[idx]
            duplicate_index = next((i for i, prior in enumerate(accepted)
                                    if rows[prior][1]["url"] == doc["url"]
                                    or float(rows[prior][2] @ embedding) >= .965), None)
            if duplicate_index is not None:
                alternatives = output[duplicate_index]["related_sources"]
                if (len(alternatives) < 6 and output[duplicate_index]["url"] != doc["url"]
                        and not any(x["url"] == doc["url"] for x in alternatives)):
                    alternatives.append({key: doc[key] for key in
                                         ("url", "title", "attribution", "credibility", "retrieved_at", "content_sha256")})
                continue
            if len(output) >= limit:
                continue
            accepted.append(idx)
            body = doc["title"] + ". " + doc["text"]
            facts = self._show_observations(doc, body)
            output.append({**doc, "rank_score": round(score, 5), "lexical_rank": ranked_lexical,
                           "semantic_similarity": round(float(scores[idx]), 5), "related_sources": [],
                           "brief": case_brief(doc["text"]) if doc["category"] in CASE_TYPES else [],
                           "indicators": facts, "entities": [
                               {**entity, "quote": body[entity["start"]:entity["end"]],
                                "source_url": doc["url"], "retrieved_at": doc["retrieved_at"],
                                "content_sha256": doc["content_sha256"], "credibility": doc["credibility"]}
                               for entity in self.entities(body)
                           ]})
        return {"items": output, "planner": {key: plan[key] for key in ("keywords", "indicators", "techniques", "entities", "anchors")},
                "snapshot": self.db.health()["snapshot"], "mode": "offline_index"}

    @staticmethod
    def _freshness(value: str | None) -> float:
        if not value:
            return .85
        date = datetime.fromisoformat(value)
        if date.tzinfo is None:
            date = date.replace(tzinfo=timezone.utc)
        age = max(0, (datetime.now(timezone.utc) - date).days)
        return .78 + .22 * (2 ** (-age / 730))

    @staticmethod
    def _show_observations(doc: dict, body: str) -> list[dict]:
        return [{"type": kind, "value": value, "normalized": normalized,
                 "location": {"representation": "title + separator + excerpt", "char_start": start, "char_end": end},
                 "classification": "FACT", "source_url": doc["url"], "retrieved_at": doc["retrieved_at"],
                 "content_sha256": doc["content_sha256"], "credibility": doc["credibility"]}
                for kind, value, normalized, start, end in indicators(body) if kind in SHOWABLE][:24]

    def get(self, identity: str) -> tuple[PublicDoc, str, str]:
        with self.db.connect() as db:
            row = db.execute("""SELECT d.payload,s.snapshot_id FROM public_docs d JOIN snapshot_members s ON s.doc_id=d.doc_id
                                WHERE d.doc_id=? AND (? OR json_extract(d.payload,'$.portable')=1)
                                ORDER BY s.snapshot_id LIMIT 1""", (identity, self.db.options.noncommercial)).fetchone()
        if row is None:
            raise KeyError(identity)
        doc = PublicDoc(**json.loads(row["payload"]))
        return doc, row["snapshot_id"], self.version
