"""Local lifecycle operations, immutable projections and PII redaction."""
from __future__ import annotations
import hashlib
import json
import re
import io
from pathlib import Path
from .auth import Actor, AccessDenied, require_case
from .store import Store, audit, canonical, uid, utcnow, verify_ledger
from .vault import Vault, stream_hash, Digests

PII = re.compile(r"[\w.+-]+@[\w.-]+\.[a-zA-Z]{2,}|(?<!\w)(?:\+?\d[\d ()-]{8,}\d)(?!\w)")
SENSITIVE = {"email","phone","username","btc_wallet","eth_wallet","wallet","person","location"}
HIDDEN = {"notes","body","question","quote","reported_excerpt","statement","filename","title","label","reason","message","text","value","normalized_value","normalized","name","username","investigator","country","latitude","longitude","coordinates","geo_point","original_path"}


def mask(value, parent: str = ""):
    """Recursively redact free text and structured PII across existing API shapes."""
    if isinstance(value, list):
        if parent == "disk_scan_warnings":
            return [{"filename": "[restricted]",
                     "warnings": [warning.partition(":")[0] for warning in entry["warnings"]]}
                    for entry in value]
        if parent == "container":
            return ["[restricted]" for _ in value]
        return [mask(item, parent) for item in value]
    if isinstance(value, dict):
        sensitive = value.get("pii") or str(value.get("type", value.get("kind", ""))).lower() in SENSITIVE
        return {key: "[restricted]" if isinstance(item,str) and ((sensitive and key in HIDDEN) or key in {"notes", "body", "quote", "question"}) else mask(item, key)
                for key, item in value.items()}
    if isinstance(value, str):
        if parent == "tags":
            try:
                return canonical(["[restricted]" for _ in json.loads(value)])
            except (ValueError,TypeError):
                return "[]"
        if parent in {"result", "details", "provenance", "explanation"}:
            try:
                return canonical(mask(json.loads(value)))
            except (ValueError, TypeError):
                return "[restricted]"
        if parent in HIDDEN:
            return "[restricted]" if value else value
        return re.sub(r"[\w.+-]+@[\w.-]+\.[a-zA-Z]{2,}", "[restricted]", value)
    return value


def permitted_case(db, actor: Actor, identity: str, write: bool = False):
    """Authorize lifecycle routes through the existing per-case policy."""
    return require_case(db, actor, identity, "custodian" if write else "reviewer")


def transfer(store: Store, actor: Actor, source: str, target: str, selected: list[str], operation: str) -> list[str]:
    """Copy receipts by verified digest, preserving original case and provenance."""
    if source == target or not selected or len(selected) > 200:
        raise ValueError("Choose different cases and one to 200 evidence receipts.")
    with store.connect() as db:
        permitted_case(db, actor, source, True)
        target_case = permitted_case(db, actor, target, True)
        if target_case["archived"]:
            raise ValueError("Target case is archived.")
        rows = []
        for identity in dict.fromkeys(selected):
            row = db.execute("""SELECT e.*,b.md5,b.byte_count,p.provenance FROM evidence e
                JOIN blobs b ON b.sha256=e.sha256 LEFT JOIN public_receipts p ON p.evidence_id=e.id
                WHERE e.id=? AND e.case_id=?""", (identity, source)).fetchone()
            if row is None:
                raise AccessDenied()
            rows.append(dict(row))
    vault = Vault(store)
    # Preflight all originals before beginning receipt publication.
    for row in rows:
        expected = Digests(row["sha256"], row["md5"], row["byte_count"])
        with vault.open_original(expected) as handle:
            if stream_hash(handle, maximum=expected.byte_count) != expected:
                raise ValueError("Evidence integrity check failed.")
    imported = []
    for row in rows:
        origin = f"case-transfer:{source}:{target}:{row['id']}"
        with store.connect() as db:
            prior = db.execute("SELECT id FROM evidence WHERE legacy_origin=?", (origin,)).fetchone()
        if prior:
            new_id=prior["id"]
        else:
            expected = Digests(row["sha256"], row["md5"], row["byte_count"])
            with vault.open_original(expected) as handle:
                receipt = vault.ingest(handle, row["filename"], target, actor, expected_sha=row["sha256"],
                                       legacy_origin=origin, public_source=json.loads(row["provenance"]) if row["provenance"] else None)
            new_id = receipt["evidence_id"]
        with store.connect(write=True) as db:
            lineage=hashlib.sha256(origin.encode()).hexdigest()
            if db.execute("SELECT 1 FROM case_lineage WHERE id=?",(lineage,)).fetchone():
                imported.append(new_id)
                continue
            db.execute("INSERT INTO case_lineage VALUES(?,?,?,?,?,?,?)",
                       (lineage, source, target, row["id"], new_id, operation, utcnow()))
            for case in (source, target):
                audit(db, actor.id, "case." + operation, case_id=case,
                      details={"source": source, "target": target, "source_evidence": row["id"], "target_evidence": new_id})
        imported.append(new_id)
    return imported


def snapshot(store: Store, actor: Actor, case_id: str) -> dict:
    """Read a consistent case record and verify all included originals and the ledger."""
    with store.connect() as db:
        db.execute("BEGIN")
        case = dict(permitted_case(db, actor, case_id))
        detail = dict(db.execute("SELECT * FROM case_details WHERE case_id=?", (case_id,)).fetchone())
        evidence = [dict(row) for row in db.execute("""SELECT e.*,b.md5,b.byte_count,p.provenance FROM evidence e
            JOIN blobs b ON b.sha256=e.sha256 LEFT JOIN public_receipts p ON p.evidence_id=e.id
            WHERE e.case_id=? ORDER BY e.created_at,e.id""", (case_id,))]
        scan_warnings: dict[str, list] = {"disk-image-v1": [], "windows-minidump-v1": []}
        for row in db.execute("""SELECT e.filename,j.parser,j.warnings FROM evidence e JOIN jobs j ON j.id=(
                SELECT id FROM jobs WHERE evidence_id=e.id ORDER BY created_at DESC,id DESC LIMIT 1)
                WHERE e.case_id=? AND j.parser IN ('disk-image-v1','windows-minidump-v1') AND j.warnings<>'[]'
                ORDER BY e.created_at,e.id""", (case_id,)):
            scan_warnings[row["parser"]].append({"filename": row["filename"], "warnings": json.loads(row["warnings"])})
        artifacts = [dict(row) for row in db.execute("""SELECT a.* FROM artifacts a WHERE case_id=?
            AND a.job_id=(SELECT j.id FROM jobs j WHERE j.evidence_id=a.source_evidence_id
                          ORDER BY j.created_at DESC,j.id DESC LIMIT 1) ORDER BY created_at,id""", (case_id,))]
        chain = [dict(row) for row in db.execute("SELECT * FROM audit WHERE case_id=? ORDER BY seq", (case_id,))]
        ledger = verify_ledger(db)
        ai = [dict(row) for row in db.execute("SELECT * FROM ai_runs WHERE case_id=? AND status='succeeded' ORDER BY created_at,id", (case_id,))]
        cited = [dict(row) for row in db.execute("""SELECT DISTINCT a.* FROM artifacts a JOIN ai_sources s ON s.artifact_id=a.id
                   JOIN ai_runs r ON r.id=s.run_id WHERE r.case_id=? ORDER BY a.id""", (case_id,))]
        notes = [dict(row) for row in db.execute("SELECT * FROM case_notes WHERE case_id=? ORDER BY created_at,id", (case_id,))]
        lineage = [dict(row) for row in db.execute("SELECT * FROM case_lineage WHERE source_case=? OR target_case=?", (case_id,case_id))]
        signoffs = [dict(row) for row in db.execute("SELECT r.*,u.username AS investigator FROM report_signoffs r JOIN users u ON u.id=r.actor WHERE r.case_id=? ORDER BY r.created_at,r.id", (case_id,))]
    vault = Vault(store)
    for row in evidence:
        expected = Digests(row["sha256"], row["md5"], row["byte_count"])
        with vault.open_original(expected) as handle:
            if stream_hash(handle, maximum=expected.byte_count) != expected:
                raise ValueError("Evidence integrity check failed.")
    data = {"case": case, "details": detail, "evidence": evidence, "artifacts": artifacts,
            "custody": chain, "ai": ai, "notes": notes, "lineage": lineage, "cited_artifacts":cited}
    if scan_warnings["disk-image-v1"]:
        data["disk_scan_warnings"] = scan_warnings["disk-image-v1"]
    if scan_warnings["windows-minidump-v1"]:
        data["memory_scan_warnings"] = scan_warnings["windows-minidump-v1"]
    # Workflow reads append audit events. Bind approval to substantive case material.
    content = {key: value for key,value in data.items() if key != "custody"}
    content["case"] = {k:v for k,v in case.items() if k != "role"}
    data["snapshot_sha256"] = hashlib.sha256(canonical(content).encode()).hexdigest()
    data["audit_head"] = {"sequence":ledger[0],"sha256":ledger[1]}
    data["signoffs"] = signoffs
    return data

