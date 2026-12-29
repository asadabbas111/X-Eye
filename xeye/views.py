"""Paginated forensic views and role-aware artifact serialization."""

from __future__ import annotations

import base64
import binascii
import json
import sqlite3
from typing import Any


def cursor_encode(key: str, row_id: str) -> str:
    """Create an opaque seek cursor."""
    return base64.urlsafe_b64encode(json.dumps((key, row_id)).encode()).decode()


def cursor_decode(cursor: str | None) -> tuple[str, str]:
    """Decode a seek cursor, with a bounded representation."""
    if cursor is None:
        return "", ""
    try:
        if len(cursor) > 256:
            raise ValueError
        payload = json.loads(base64.b64decode(cursor, altchars=b"-_", validate=True))
        if isinstance(payload, list) and len(payload) == 2 and all(isinstance(v, str) for v in payload):
            return payload[0], payload[1]
    except (ValueError, binascii.Error, UnicodeError):
        pass
    raise ValueError("invalid_cursor")


def job_view(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    """Expose progress and findings versions without internal leases."""
    data = dict(row)
    result = {name: data[name] for name in (
        "id", "evidence_id", "status", "attempt", "max_attempts", "progress",
        "error_code", "parser", "processor_version", "created_at", "finished_at",
    )}
    result["warnings"] = json.loads(data["warnings"])
    result["media_bytes_read"] = data.get("media_bytes_read")
    result["media_bytes_total"] = data.get("media_bytes_total")
    result["retry_at"] = data["available_at"] if data["status"] == "retry" else None
    return result


def artifacts_page(
    db: sqlite3.Connection, case_id: str, *, order: str, cursor: tuple[str, str],
    limit: int, kind: str | None, redact: bool, run_id: str | None = None,
) -> dict[str, Any]:
    """Seek through indexed observations or dated timeline entries."""
    column = "timestamp" if order == "timeline" else "created_at"
    clause = "AND a.timestamp IS NOT NULL AND a.type='timestamp'" if order == "timeline" else ""
    args: list[Any] = [case_id, *cursor]
    if kind:
        clause += " AND a.type=?"
        args.append(kind)
    if run_id:
        clause += " AND a.job_id=?"
        args.append(run_id)
    else:
        clause += """ AND a.job_id=(SELECT j.id FROM jobs j WHERE j.evidence_id=e.id
                         ORDER BY j.created_at DESC,j.id DESC LIMIT 1)"""
    rows = db.execute(
        f"""SELECT a.*,e.filename,e.sha256,b.md5,j.processor_version,p.provenance AS public_source FROM artifacts a
            JOIN evidence e ON e.id=a.source_evidence_id JOIN blobs b ON b.sha256=e.sha256
            LEFT JOIN public_receipts p ON p.evidence_id=e.id
            JOIN jobs j ON j.id=a.job_id WHERE a.case_id=? AND (a.{column},a.id)>(?,?) {clause}
            ORDER BY a.{column},a.id LIMIT ?""", (*args, limit + 1),
    ).fetchall()
    items = []
    for row in rows[:limit]:
        result = dict(row)
        result["location"] = json.loads(result["location"])
        if result["public_source"]:
            result["public_source"] = json.loads(result["public_source"])
        result["pii"] = bool(result["pii"])
        result["classification"] = "OCR_TRANSCRIPTION" if "/tesseract-tsv-v1" in result["extraction_method"] else "FACT"
        if redact and result["pii"]:
            result["value"] = result["normalized_value"] = "[restricted]"
        items.append(result)
    new_cursor = cursor_encode(rows[limit - 1][column], rows[limit - 1]["id"]) if len(rows) > limit else None
    return {"items": items, "next_cursor": new_cursor}
