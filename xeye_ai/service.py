"""Case-scoped Phase 3 jobs, verified evidence snapshots, and persistent results."""

from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import time
from pathlib import Path
from typing import Any

from xeye.auth import AccessDenied, Actor, require_case
from xeye.models import EvidenceError
from xeye.store import Store, audit, canonical, log, uid, utcnow
from xeye.vault import Vault

from .common import Observation, digest
from .case_search import CaseSearch
from .engine import Engine

MAX_ARTIFACTS = 240
MAX_ORIGINALS = 24
MAX_ATTEMPTS = 2
LEASE_SECONDS = 600
EVIDENCE_GROUPS = (
    ("Email", {"mail_body", "mail_header"}),
    ("Message", {"chat_message", "chat_field"}),
    ("File contents", {"text", "document_text", "json_field", "csv_field", "autopsy_attribute"}),
    ("OCR transcription", {"ocr_text"}),
    ("Browser or log record", {"browser_visit", "windows_event", "syslog_event", "web_access"}),
    ("Memory dump", {"memory_dump", "memory_system", "memory_process", "memory_map"}),
    ("Memory review lead", {"memory_exception", "memory_region"}),
    ("Memory module or thread", {"memory_module", "memory_thread"}),
    ("File or indicator", {"file_inventory", "autopsy_file", "known_bad", "yara_match", "ipv4", "ipv6", "url"}),
)


def model_root() -> Path:
    """Get the model package path without reading system caches."""
    return Path(os.getenv("XEYE_MODELS_DIR", str(Path(__file__).resolve().parents[1] / "models"))).resolve()


def _current_artifacts(db: sqlite3.Connection, case_id: str, ids: list[str],
                       search: CaseSearch | None = None) -> list[sqlite3.Row]:
    fields = "a.*,e.filename,e.sha256,b.md5,b.byte_count,p.provenance AS public_source"
    scope = """
        FROM artifacts a JOIN evidence e ON e.id=a.source_evidence_id JOIN blobs b ON b.sha256=e.sha256
        LEFT JOIN public_receipts p ON p.evidence_id=e.id
        WHERE a.case_id=? AND length(trim(a.value))>0 AND a.type!='timestamp'
          AND a.job_id=(SELECT j.id FROM jobs j WHERE j.evidence_id=e.id
                        ORDER BY j.created_at DESC,j.id DESC LIMIT 1)
          AND (?='[]' OR a.id IN (SELECT value FROM json_each(?)))
    """
    sequence = canonical(ids)
    args = (case_id, sequence, sequence, MAX_ARTIFACTS + 1)
    if search:
        db.create_function("evidence_rank", 5, search.rank, deterministic=True)
        sql = f"""
            SELECT {fields}, evidence_rank(a.value,e.filename,a.location,a.type,a.timestamp) AS match_rank
            {scope}
            {"AND evidence_rank(a.value,e.filename,a.location,a.type,a.timestamp)>0" if search.explicit else ""}
            ORDER BY match_rank DESC, a.created_at, a.id LIMIT ?
        """
        return db.execute(sql, args).fetchall()
    sql = f"""
        SELECT {fields} {scope}
        ORDER BY CASE WHEN ROW_NUMBER() OVER (
            PARTITION BY a.type
            ORDER BY CASE WHEN json_extract(a.location,'$.container[#-1].hash_verdict')='good' THEN 1 ELSE 0 END,
                     a.created_at,a.id
        ) <= 4 THEN 0 ELSE 1 END, CASE
            WHEN a.type='known_bad' THEN -1
            WHEN COALESCE(json_extract(a.location,'$.container[#-1].hash_verdict'),'')='good' THEN 3
                        WHEN a.type IN ('mail_body','chat_message','chat_field','memory_exception',
                                        'memory_process','memory_region','memory_map','memory_system','memory_dump') THEN 0
            WHEN a.type IN ('syslog_event','web_access','text','document_text','ocr_text',
                            'browser_visit','autopsy_attribute') THEN 1
            WHEN a.type IN ('cve','ipv4','ipv6','sha256','md5','url','file_path') THEN 1 ELSE 2 END,
            a.created_at,a.id
        LIMIT ?
    """
    return db.execute(sql, args).fetchall()


def _observe(row: sqlite3.Row) -> Observation:
    return Observation(
        row["id"], row["type"], row["value"], row["normalized_value"], row["timestamp"], row["original_timezone"],
        row["source_evidence_id"], row["sha256"], row["md5"], row["filename"], json.loads(row["location"]), bool(row["pii"]),
        json.loads(row["public_source"]) if row["public_source"] else None,
    )


def _evidence_highlights(rows: list[Observation]) -> list[dict[str, Any]]:
    """Select short verbatim examples across available evidence categories."""
    highlights = []
    for label, accepted in EVIDENCE_GROUPS:
        seen = set()
        for row in rows:
            if row.type not in accepted or not row.value.strip():
                continue
            start = len(row.value) - len(row.value.lstrip())
            end = min(len(row.value.rstrip()), start + 420)
            quote = row.value[start:end]
            if quote in seen:
                continue
            seen.add(quote)
            highlights.append({
                **row.cite(start, end), "category": label, "artifact_type": row.type,
                "timestamp": row.timestamp, "excerpt_truncated": end < len(row.value.rstrip()),
            })
            if len(seen) == 3:
                break
    return highlights


def _rarity(
    db: sqlite3.Connection, case_id: str, actor: Actor, rows: list[Observation],
) -> dict[tuple[str, str], float]:
    """Use only the investigator's accessible case space for rarity counts."""
    values = {(item.type, item.normalized) for item in rows}
    counts = {}
    for category, normalized in values:
        other = db.execute(
            """SELECT count(DISTINCT a.case_id) FROM artifacts a
               WHERE a.type=? AND a.normalized_value=? AND a.case_id<>?
                 AND (? OR EXISTS (SELECT 1 FROM memberships m WHERE m.case_id=a.case_id AND m.user_id=?))
                 AND a.job_id=(SELECT j.id FROM jobs j WHERE j.evidence_id=a.source_evidence_id
                               ORDER BY j.created_at DESC,j.id DESC LIMIT 1)""",
            (category, normalized, case_id, actor.admin, actor.id),
        ).fetchone()[0]
        counts[(category, normalized.casefold())] = 1.0 / (1 + other)
    return counts


def _event(db: sqlite3.Connection, job: sqlite3.Row, action: str, details: dict[str, Any]) -> None:
    audit(db, job["user_id"], action, case_id=job["case_id"], details={"run_id": job["id"], **details})


class AnalysisWorker:
    """Claim a case analysis and process only evidence verified for that run."""

    def __init__(self, store: Store, bundle: Path | None = None) -> None:
        self.store = store
        self.bundle = bundle or model_root()
        self.engine = Engine(self.bundle, threads=max(1, min(8, int(os.getenv("XEYE_AI_THREADS", "2")))))
        self.vault = Vault(store)
        with store.connect(write=True) as db:
            for item in self.engine.registry.values():
                db.execute(
                    "INSERT OR IGNORE INTO ai_model_registry VALUES(?,?,?,?,?)",
                    (item["name"], item["version"], item["training_data_sha256"], item["trained_at"], canonical(item)),
                )

    def claim(self) -> sqlite3.Row | None:
        """Lease one queued job and recover interrupted runs."""
        now = time.time()
        with self.store.connect(write=True) as db:
            expired = db.execute("SELECT * FROM ai_runs WHERE status='running' AND lease_until<=?", (now,)).fetchall()
            for item in expired:
                retry = item["attempts"] < MAX_ATTEMPTS
                db.execute("""UPDATE ai_runs SET status=?,progress=?,error_code='lease_expired',
                              lease_until=NULL,lease_token=NULL,finished_at=? WHERE id=?""",
                           ("queued" if retry else "failed", 0 if retry else 100, None if retry else utcnow(), item["id"]))
                _event(db, item, "ai.lease_expired", {"retry": retry})
            candidate = db.execute(
                """SELECT id FROM ai_runs WHERE status='queued'
                   ORDER BY CASE mode WHEN 'qa' THEN 0 ELSE 1 END,created_at,id LIMIT 1"""
            ).fetchone()
            if candidate is None:
                return None
            db.execute("""UPDATE ai_runs SET status='running',progress=10,attempts=attempts+1,error_code=NULL,
                          lease_token=?,lease_until=? WHERE id=?""", (uid(), now + LEASE_SECONDS, candidate["id"]))
            job = db.execute("SELECT * FROM ai_runs WHERE id=?", (candidate["id"],)).fetchone()
            _event(db, job, "ai.started", {"mode": job["mode"]})
        return job

    def _snapshot(self, job: sqlite3.Row, search: CaseSearch | None = None) -> tuple[list[Observation], dict, list[str], bool]:
        with self.store.connect() as db:
            user = db.execute("SELECT u.*,s.role FROM users u JOIN user_security s ON s.user_id=u.id WHERE u.id=?", (job["user_id"],)).fetchone()
            actor = Actor(user["id"], user["username"], bool(user["admin"]), user["role"])
            if require_case(db, actor, job["case_id"], "investigator")["archived"]:
                raise AccessDenied()
            selected = _current_artifacts(db, job["case_id"], json.loads(job["artifact_ids"]), search)
        observation_count_limited = len(selected) > MAX_ARTIFACTS
        permission_limited = False
        verification: dict[str, bool] = {}
        accepted, failed = [], []
        with tempfile.TemporaryDirectory(dir=self.store.settings.root / "scratch") as directory:
            for row in selected[:MAX_ARTIFACTS]:
                evidence_id = row["source_evidence_id"]
                if evidence_id not in verification:
                    if len(verification) >= MAX_ORIGINALS:
                        permission_limited = True
                        continue
                    copy = Path(directory) / "verification"
                    with self.store.connect() as db:
                        evidence = db.execute("SELECT e.*,b.md5,b.byte_count FROM evidence e JOIN blobs b ON b.sha256=e.sha256 "
                                              "WHERE e.id=? AND e.case_id=?", (evidence_id, job["case_id"])).fetchone()
                    try:
                        self.vault.verified_copy(evidence, copy, actor.id, "local-ai:" + job["id"])
                    except EvidenceError:
                        verification[evidence_id] = False
                        failed.append(evidence_id)
                    else:
                        verification[evidence_id] = True
                    finally:
                        copy.unlink(missing_ok=True)
                if verification[evidence_id]:
                    accepted.append(_observe(row))
        with self.store.connect() as db:
            require_case(db, actor, job["case_id"], "investigator")
            rarity = _rarity(db, job["case_id"], actor, accepted) if job["mode"] != "qa" else {}
        return accepted, rarity, failed, observation_count_limited or permission_limited

    def _progress(self, job: sqlite3.Row, percent: int) -> None:
        with self.store.connect(write=True) as db:
            db.execute("UPDATE ai_runs SET progress=? WHERE id=? AND lease_token=? AND status='running'",
                       (percent, job["id"], job["lease_token"]))

    def process_one(self) -> bool:
        """Process one run without blocking new evidence requests."""
        job = self.claim()
        if job is None:
            return False
        try:
            question = job["question"] or ""
            search = CaseSearch(question) if job["mode"] == "qa" else None
            rows, rarity, failed, limited = self._snapshot(job, search)
            self._progress(job, 45)
            if search and search.explicit:
                highlights, more = search.matches(rows)
                limited = limited or more
                report = {"status": "matches_found" if highlights else "insufficient_evidence",
                          "message": None if highlights else "No verified records matched that search.",
                          "claims": [], "evidence_highlights": highlights, "model_versions": {}}
            elif search:
                report = self.engine.answer(job["case_id"], rows, question)
            else:
                report = self.engine.analyze(job["case_id"], rows, rarity, mode=job["mode"])
                highlights = _evidence_highlights(rows)
                report["evidence_highlights"] = highlights
                if highlights and report["status"] == "insufficient_evidence":
                    report.update(status="complete", message="Source excerpts are available for review.")
            snapshot = digest([(item.id, item.sha256, digest(item.value)) for item in rows])
            report.update({"scope_artifacts": len(rows), "scope_limited": limited, "excluded_evidence_ids": failed})
            references = {citation["artifact_id"] for claim in report["claims"] for citation in claim["citations"]}
            references.update(item["artifact_id"] for item in report.get("evidence_highlights", []))
            with self.store.connect(write=True) as db:
                update = db.execute(
                    """UPDATE ai_runs SET status='succeeded',progress=100,result=?,model_versions=?,snapshot_sha256=?,
                       lease_token=NULL,lease_until=NULL,finished_at=?
                       WHERE id=? AND lease_token=? AND status='running' AND lease_until>?""",
                    (canonical(report), canonical(report["model_versions"]), snapshot, utcnow(), job["id"],
                     job["lease_token"], time.time()),
                )
                if update.rowcount:
                    db.executemany("INSERT INTO ai_sources VALUES(?,?)", [(job["id"], item) for item in sorted(references)])
                    _event(db, job, "ai.completed", {"claim_count": len(report["claims"]), "snapshot_sha256": snapshot,
                                                      "verification_exclusions": len(failed), "outcome": report["status"]})
            log("ai.completed", run=job["id"], claims=len(report["claims"]))
        except Exception as error:
            if isinstance(error, AccessDenied):
                code = "case_access_revoked"
            else:
                code = "local_analysis_failed:" + type(error).__name__
            retry = isinstance(error, (OSError, sqlite3.OperationalError)) and job["attempts"] < MAX_ATTEMPTS
            with self.store.connect(write=True) as db:
                changed = db.execute("""UPDATE ai_runs SET status=?,progress=?,error_code=?,lease_token=NULL,
                                        lease_until=NULL,finished_at=? WHERE id=? AND lease_token=?""",
                                     ("queued" if retry else "failed", 0 if retry else 100, code,
                                      None if retry else utcnow(), job["id"], job["lease_token"])).rowcount
                if changed:
                    _event(db, job, "ai.retry" if retry else "ai.failed", {"error_code": code})
            log("ai.failed", run=job["id"], code=code)
        return True
