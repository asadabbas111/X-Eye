"""Read-only migration of legacy cases and verified original bytes."""

from __future__ import annotations

import re
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

from .auth import Actor
from .models import EvidenceError
from .store import Store, audit, canonical, utcnow
from .vault import Vault


def import_phase1(store: Store, source_root: Path, actor: Actor) -> dict[str, Any]:
    """Import stable IDs, case notes and files from a closed Phase 1 workspace."""
    if not actor.admin:
        raise ValueError("Legacy migration requires a local administrator.")
    source_root = source_root.resolve()
    source = source_root / "xeye.sqlite3"
    wal = source.with_name(source.name + "-wal")
    if not source.is_file() or (wal.exists() and wal.stat().st_size):
        raise ValueError("Supply a closed, checkpointed Phase 1 workspace with xeye.sqlite3.")
    files = source_root / "evidence"
    vault = Vault(store)
    result: dict[str, Any] = {"cases_added": 0, "files_added": 0, "files_already_imported": 0, "errors": []}
    with closing(sqlite3.connect(source.as_uri() + "?mode=ro&immutable=1", uri=True)) as old:
        old.row_factory = sqlite3.Row
        old.execute("PRAGMA trusted_schema=OFF")
        for case in old.execute("SELECT * FROM cases ORDER BY id"):
            case_id = case["id"]
            if not re.fullmatch(r"case-[a-f0-9]{12}", case_id):
                raise ValueError("Unexpected Phase 1 case identifier.")
            metadata = canonical({key: case[key] for key in (
                "kind", "source_name", "source_url", "source_status", "created_at", "updated_at", "is_demo",
            )})
            with store.connect(write=True) as db:
                added = db.execute(
                    """INSERT OR IGNORE INTO cases(id,title,notes,legacy_source,created_at) VALUES(?,?,?,?,?)""",
                    (case_id, case["title"], case["description"], metadata, utcnow()),
                ).rowcount
                if added:
                    db.execute("INSERT INTO memberships VALUES(?,?,'custodian')", (case_id, actor.id))
                    audit(db, actor.id, "case.legacy_imported", case_id=case_id)
                    result["cases_added"] += 1
        for evidence in old.execute("SELECT * FROM evidence ORDER BY id"):
            case_id, original_id = evidence["case_id"], evidence["id"]
            stored = evidence["stored_name"]
            try:
                if (not re.fullmatch(r"ev-[a-f0-9]{12}", original_id)
                        or not re.fullmatch(r"ev-[a-f0-9]{12}\.[a-z0-9]+", stored)
                        or files.is_symlink()):
                    raise EvidenceError("unsafe_legacy_path_or_id")
                original = files / stored
                if original.is_symlink() or not original.is_file():
                    raise EvidenceError("legacy_original_missing")
                with original.open("rb") as stream:
                    receipt = vault.ingest(
                        stream, evidence["filename"], case_id, actor, expected_sha=evidence["sha256"],
                        legacy_origin=original_id, evidence_id=original_id,
                    )
                result["files_added" if receipt["job_id"] else "files_already_imported"] += 1
            except (EvidenceError, OSError) as error:
                code = str(error) if isinstance(error, EvidenceError) else "legacy_read_error"
                result["errors"].append({"evidence_id": original_id, "code": code})
                with store.connect(write=True) as db:
                    audit(db, actor.id, "evidence.legacy_import_rejected", case_id=case_id,
                          sha256=evidence["sha256"], details={"legacy_id": original_id, "code": code})
    return result
