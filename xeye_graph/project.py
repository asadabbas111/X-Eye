"""Load authorized source data from the forensic vault and checked public snapshots."""

from __future__ import annotations

import io
import json
import re
from collections import Counter
from datetime import date
from pathlib import Path
from typing import Callable

import numpy as np
import ppdeep

from xeye.indicators import indicators
from xeye.models import EvidenceError
from xeye.store import Store, audit
from xeye.vault import Digests, Vault, stream_hash
from xeye_ai.engine import load_registry
from xeye_ai.onnx_cpu import CpuModel, unit
from xeye_ai.service import model_root
from xeye_research.domain import PublicDoc, read_snapshot, validate_doc

from .domain import Item, Profile
from .signals import EXACT

DEMO = Path(__file__).resolve().parents[1] / "knowledge/demo.json"
ITEM_TYPES = {"ipv4": "ip", "ipv6": "ip", "md5": "hash", "sha1": "hash", "sha256": "hash",
              "eth_wallet": "wallet", "btc_wallet": "wallet", "domain": "domain", "username": "username", "email": "email"}
TEXT_TYPES = {"text", "ocr_text", "mail_body", "chat_message", "syslog_event", "web_access",
              "windows_event", "json", "csv_row", "public_report", "document_text"}
TECHNIQUE = re.compile(r"(?<![\w])T[1-9][0-9]{3}(?:\.[0-9]{3})?(?![\w])")
TOPIC = re.compile(r"(?<![\w-])([A-Z][A-Za-z0-9-]{2,30})\s+(?i:ransomware|botnet|malware)\b")
GENERIC_NAMES = frozenset("advances against analysis arbitrary chinese combating critical dangerous european generic international justice known malicious microsoft mobile new prolific recent remote research russian suspected the this variants windows".split())
COUNTRY = re.compile(r'(?i)\b(?:country(?:_code)?|geo_country|incident_country)["\x27 ]*\s*[:=]\s*["\x27 ]*([A-Z]{2})\b')
COORDINATES = re.compile(r'(?i)\b(?:geo_point|incident_coordinates)\s*[:=]\s*(-?\d{1,3}(?:\.\d+)?)\s*,\s*(-?\d{1,3}(?:\.\d+)?)')
REPORTS = {"incident", "advisory", "news", "report"}
MAX_FUZZY_BYTES = 2 * 1024 * 1024


def _observations(text: str, citation: dict, known_ttps: set[str]) -> list[Item]:
    result = []
    for match in TECHNIQUE.finditer(text):
        if match.group() in known_ttps:
            result.append(Item("ttp", match.group(), {**citation, "text_span": list(match.span())}))
    for match in TOPIC.finditer(text):
        value = match[1].casefold()
        if value not in GENERIC_NAMES:
            result.append(Item("topic", value, {**citation, "text_span": list(match.span(1)), "method": "graph.reported_name"}))
    for match in COUNTRY.finditer(text):
        result.append(Item("geo", match[1].upper(), {**citation, "text_span": list(match.span(1))}))
    for match in COORDINATES.finditer(text):
        latitude, longitude = float(match[1]), float(match[2])
        if abs(latitude) <= 90 and abs(longitude) <= 180:
            result.append(Item("point", f"{latitude:.6f},{longitude:.6f}",
                               {**citation, "text_span": list(match.span()), "pii": True}))
    return result


def _valid_date(value: str | None) -> str | None:
    if value:
        try:
            return date.fromisoformat(value[:10]).isoformat()
        except ValueError:
            return None
    return None


def _bound(items: list[Item]) -> list[Item]:
    counts: Counter = Counter()
    used = set()
    output = []
    for item in items:
        scope = (item.kind, item.value) if item.kind != "evidence" else ("evidence", item.citation["evidence_id"])
        if scope not in used and counts[item.kind] < 80:
            used.add(scope)
            counts[item.kind] += 1
            output.append(item)
    return output


class Projector:
    """Read immutable verified bytes and reuse the installed Phase 3 CPU encoder."""

    def __init__(self, store: Store, model_path: Path | None = None) -> None:
        self.store = store
        self.vault = Vault(store)
        self.model_path = model_path or model_root()
        self.encoder: CpuModel | None = None
        self.version = ""
        self.techniques = {row["id"] for row in json.loads((self.model_path / "attack/catalog.json").read_bytes())}

    def encode_many(self, profiles: list[Profile]) -> None:
        """Encode bounded evidence excerpts in batches and mean-pool by case."""
        inputs = [item.value for profile in profiles for item in profile.narrative]
        if not inputs:
            return
        if self.encoder is None:
            registry = load_registry(self.model_path)
            self.version = registry["evidence-rag"]["files"]["encoder/model.onnx"][:16]
            self.encoder = CpuModel(self.model_path / "encoder/model.onnx",
                                    self.model_path / "encoder/tokenizer.json", 160)
        vectors = self.encoder.encode(inputs)
        start = 0
        for profile in profiles:
            end = start + len(profile.narrative)
            if end > start:
                profile.vector = unit(vectors[start:end].mean(axis=0, keepdims=True))[0].tolist()
                profile.encoder = self.version
            start = end

    def public(self, row: PublicDoc) -> Profile:
        """Project one verified public report with byte-independent snapshot provenance."""
        text = row.title + "\n" + row.text
        identity = "public:" + row.id
        citation = {"evidence_id": identity, "filename": row.title, "sha256": row.content_sha256,
                    "source_url": row.url, "retrieved_at": row.retrieved_at, "publisher_payload_sha256": row.payload_sha256,
                    "credibility": row.credibility, "location": {"representation": "title + newline + excerpt"},
                    "method": "public.snapshot"}
        items = [Item("evidence", row.title, citation)]
        for kind, _, value, start, end in indicators(text):
            if kind in ITEM_TYPES:
                pointer = {**citation, "text_span": [start, end], "method": "phase2.indicators"}
                items.append(Item(ITEM_TYPES[kind], value, pointer))
        items.extend(point for point in _observations(text, {**citation, "method": "graph.explicit_field"}, self.techniques)
                     if point.kind != "point")
        # Publication date is available for navigation. It is not used as incident time.
        narrative = [Item("narrative", text[:600], {**citation, "text_span": [0, min(len(text), 600)]})]
        return Profile(identity, row.title, "public", row.published_at or row.retrieved_at, _bound(items), narrative)

    def _verify(self, evidence: dict, fuzzy: Callable[[str, bytes | None], str | None]) -> tuple[bool, str | None]:
        expected = Digests(evidence["sha256"], evidence["md5"], evidence["byte_count"])
        buffer = (io.BytesIO() if 4096 <= expected.byte_count <= MAX_FUZZY_BYTES and not evidence["provenance"]
                  and fuzzy(expected.sha256, None) is None else None)
        reason = None
        try:
            with self.vault.open_original(expected) as source:
                if stream_hash(source, target=buffer, maximum=expected.byte_count) != expected:
                    raise EvidenceError("integrity_mismatch")
        except (OSError, EvidenceError) as error:
            reason = str(error) if isinstance(error, EvidenceError) else "vault_read_failed"
        with self.store.connect(write=True) as db:
            audit(db, None, "graph.integrity_excluded" if reason else "graph.integrity_verified",
                  case_id=evidence["case_id"], evidence_id=evidence["id"], sha256=expected.sha256, md5=expected.md5,
                  details={"purpose": "correlation", "reason": reason})
        if reason:
            return False, None
        signature = fuzzy(expected.sha256, buffer.getvalue() if buffer else None)
        return True, signature

    def uploaded(self, identity: str, fuzzy: Callable[[str, bytes | None], str | None]) -> Profile:
        """Build a case projection using the latest successful extraction per receipt."""
        with self.store.connect() as db:
            db.execute("BEGIN")
            case = db.execute("SELECT * FROM cases WHERE id=?", (identity,)).fetchone()
            if case is None or case["archived"]:
                return Profile(identity, case["title"] if case else "Archived case", "uploaded",
                               case["created_at"] if case else "", archived=True)
            evidence = [dict(row) for row in db.execute(
                """SELECT e.*,b.md5,b.byte_count,p.provenance,j.id AS extraction
                   FROM evidence e JOIN blobs b ON b.sha256=e.sha256
                   LEFT JOIN public_receipts p ON p.evidence_id=e.id
                   JOIN jobs j ON j.id=(SELECT id FROM jobs WHERE evidence_id=e.id
                     AND status IN ('succeeded','failed') ORDER BY created_at DESC,id DESC LIMIT 1)
                   WHERE e.case_id=? AND j.status='succeeded' ORDER BY e.created_at,e.id LIMIT 80""", (identity,))]
            artifacts = [dict(row) for row in db.execute(
                """SELECT a.* FROM artifacts a WHERE a.case_id=?
                   AND a.job_id IN (SELECT j.id FROM jobs j JOIN evidence e ON e.id=j.evidence_id WHERE e.case_id=?
                       AND j.id=(SELECT id FROM jobs WHERE evidence_id=e.id AND status IN ('succeeded','failed')
                                 ORDER BY created_at DESC,id DESC LIMIT 1) AND j.status='succeeded')
                   ORDER BY a.created_at,a.id LIMIT 6000""", (identity, identity))]
            results = [row["result"] for row in db.execute(
                """SELECT result FROM ai_runs WHERE case_id=? AND status='succeeded' AND mode='analysis'
                   ORDER BY finished_at DESC,id DESC LIMIT 12""", (identity,))]
        items, narrative, used = [], [], {}
        sources = {}
        for blob in evidence:
            valid, signature = self._verify(blob, fuzzy)
            if not valid:
                continue
            pointer = {"evidence_id": blob["id"], "filename": blob["filename"], "sha256": blob["sha256"],
                       "md5": blob["md5"], "byte_count": blob["byte_count"],
                       "location": {"representation": "original bytes"}, "method": "ingest.digest"}
            if blob["provenance"]:
                public = json.loads(blob["provenance"])
                pointer.update({key: public[key] for key in ("source_url", "retrieved_at", "content_sha256", "credibility") if key in public})
            else:
                items.append(Item("hash", blob["sha256"], pointer))
                if signature:
                    items.append(Item("ssdeep", signature, {**pointer, "method": "ssdeep/ppdeep-20260218"}))
            sources[blob["id"]] = pointer
            items.append(Item("evidence", blob["filename"], pointer))
        dated_events = []
        for artifact in artifacts:
            original = sources.get(artifact["source_evidence_id"])
            if not original:
                continue
            pointer = {**original, "artifact_id": artifact["id"], "location": json.loads(artifact["location"]),
                       "method": artifact["extraction_method"], "confidence": artifact["confidence"],
                       "pii": bool(artifact["pii"])}
            used[artifact["id"]] = pointer
            kind, value = artifact["type"], artifact["value"]
            file_origin = pointer["location"].get("container", [])
            known_good = bool(file_origin and file_origin[-1].get("hash_verdict") == "good")
            if kind in ITEM_TYPES and artifact["normalized_value"]:
                items.append(Item(ITEM_TYPES[kind], artifact["normalized_value"], pointer))
            if kind == "known_bad":
                items.append(Item("hash", artifact["normalized_value"], pointer))
            if kind in TEXT_TYPES:
                items.extend(_observations(value, {**pointer, "method": "graph.explicit_field"}, self.techniques))
                if not known_good and len(narrative) < 4 and len(value.strip()) >= 12:
                    narrative.append(Item("narrative", value[:500], {**pointer, "text_span": [0, min(len(value), 500)]}))
            observed = _valid_date(artifact["timestamp"])
            if observed:
                dated_events.append(observed)
                items.append(Item("time", observed, {**pointer, "timestamp": artifact["timestamp"],
                                                      "original_timezone": artifact["original_timezone"]}))
        for result in results:
            for claim in json.loads(result).get("claims", []):
                source = next((source for source in claim.get("citations", [])
                               if source.get("artifact_id") in used), None)
                if source is None:
                    continue
                citation = {**used[source["artifact_id"]], "text_span": [source["start"], source["end"]],
                            "method": claim["model"], "version": claim["version"],
                            "confidence": claim["confidence"]}
                if claim["kind"] == "attack" and claim.get("technique_id") in self.techniques:
                    items.append(Item("ttp", claim["technique_id"], citation, "INFERENCE"))
                if claim["kind"] == "entity" and source.get("quote"):
                    items.append(Item("entity:" + claim.get("label", "named"), source["quote"], citation, "INFERENCE"))
        return Profile(identity, case["title"], "uploaded", min(dated_events, default=case["created_at"]),
                       _bound(items), narrative)

    def verify_peer(self, profile: Profile, session, hashes: dict[str, bool]) -> Profile:
        """Re-verify reused originals before scoring a changed case against its peers."""
        if profile.origin != "uploaded" or profile.archived:
            return profile
        failed = False
        for item in profile.items:
            if item.kind != "evidence":
                continue
            pointer = item.citation
            sha = pointer["sha256"]
            if sha not in hashes:
                try:
                    expected = Digests(sha, pointer["md5"], pointer["byte_count"])
                    with self.vault.open_original(expected) as handle:
                        hashes[sha] = stream_hash(handle, maximum=expected.byte_count) == expected
                except (OSError, EvidenceError, KeyError):
                    hashes[sha] = False
            audit(session, None, "graph.peer_verified" if hashes[sha] else "graph.peer_excluded",
                  case_id=profile.id, evidence_id=pointer["evidence_id"], sha256=sha, md5=pointer.get("md5"),
                  details={"purpose": "incremental_correlation"})
            failed |= not hashes[sha]
        if not failed:
            return profile
        # Schedule a clean projection so other links using this peer are retracted too.
        session.execute("""INSERT INTO graph_outbox(case_id) VALUES(?) ON CONFLICT(case_id) DO NOTHING""", (profile.id,))
        return Profile(profile.id, profile.label, profile.origin, profile.occurred, archived=True)


def references(path: Path = DEMO) -> tuple[int, Counter]:
    """Build a fixed public document-frequency prior independent of private cases."""
    _, docs = read_snapshot(path)
    counts: Counter = Counter()
    for row in docs:
        values = {(ITEM_TYPES[kind], value) for kind, _, value, _, _ in indicators(row.title + "\n" + row.text)
                  if kind in ITEM_TYPES and ITEM_TYPES[kind] in EXACT}
        counts.update(values)
    return len(docs), counts


def public_documents(public_db, demo: bool) -> tuple[str, list[PublicDoc]]:
    """Load the latest indexed public view, or the bundled verified demo."""
    from .domain import digest

    with public_db.connect() as db:
        newest = db.execute("SELECT id FROM imported_snapshots ORDER BY imported_at DESC,id DESC LIMIT 1").fetchone()
        if newest:
            rows = db.execute("""SELECT payload FROM public_docs WHERE active=1
                                 AND category IN ('incident','advisory','news','report') ORDER BY doc_id""").fetchall()
            documents = [validate_doc(json.loads(row["payload"])) for row in rows]
            return digest([row.id for row in documents]), documents
    if demo:
        snapshot, docs = read_snapshot(DEMO)
        return snapshot["id"], [row for row in docs if row.category in REPORTS]
    return "", []
