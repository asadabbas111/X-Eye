"""Short SQLite transactions, versioned migrations and the custody ledger."""

from __future__ import annotations

import hashlib
import json
import logging
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from .config import Settings

LOG = logging.getLogger("xeye")
GENESIS = "0" * 64


def utcnow() -> str:
    """Return a lexicographically ordered UTC timestamp."""
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def uid() -> str:
    """Create a locally unique opaque identifier."""
    return uuid4().hex


def canonical(value: Any) -> str:
    """Stable encoding for both persisted metadata and audit hashing."""
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"))


def log(event: str, **fields: Any) -> None:
    """Emit structured operational metadata without evidence contents."""
    LOG.info(canonical({"event": event, "at": utcnow(), **fields}))


class Store:
    """One SQLite database per offline evidence workspace."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.path = settings.root / "phase2.sqlite3"

    @contextmanager
    def connect(self, write: bool = False) -> Iterator[sqlite3.Connection]:
        """Open a connection with foreign keys and commit or roll back writes."""
        db = sqlite3.connect(self.path, timeout=15, isolation_level=None)
        db.row_factory = sqlite3.Row
        try:
            db.execute("PRAGMA foreign_keys=ON")
            if write:
                db.execute("PRAGMA synchronous=FULL")
                db.execute("BEGIN IMMEDIATE")
            yield db
            if write:
                db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def initialize(self) -> None:
        """Apply checked-in migrations in order, one atomic migration at a time."""
        self.settings.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.settings.vault.mkdir(mode=0o700, exist_ok=True)
        (self.settings.vault / "staging").mkdir(mode=0o700, exist_ok=True)
        (self.settings.root / "scratch").mkdir(mode=0o700, exist_ok=True)
        with self.connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
        for migration in sorted(Path(__file__).with_name("migrations").glob("*.sql")):
            version = int(migration.name.split("_", 1)[0])
            with self.connect(write=True) as db:
                if db.execute("PRAGMA user_version").fetchone()[0] >= version:
                    continue
                statement = ""
                for line in migration.read_text(encoding="utf-8").splitlines(keepends=True):
                    statement += line
                    if sqlite3.complete_statement(statement):
                        db.execute(statement)
                        statement = ""
                if statement.strip():
                    raise ValueError(f"Incomplete migration {migration.name}")
                db.execute(f"PRAGMA user_version={version}")


def audit(
    db: sqlite3.Connection,
    actor_id: str | None,
    action: str,
    *,
    case_id: str | None = None,
    evidence_id: str | None = None,
    sha256: str | None = None,
    md5: str | None = None,
    details: dict[str, Any] | None = None,
) -> str:
    """Append a hash-chained event within the caller's write transaction."""
    previous = db.execute("SELECT seq,event_hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
    event = {
        "seq": previous["seq"] + 1 if previous else 1,
        "actor_id": actor_id, "action": action, "case_id": case_id, "evidence_id": evidence_id,
        "at": utcnow(), "sha256": sha256, "md5": md5, "details": canonical(details or {}),
        "previous_hash": previous["event_hash"] if previous else GENESIS,
    }
    digest = hashlib.sha256(canonical(event).encode()).hexdigest()
    db.execute(
        """INSERT INTO audit(seq,actor_id,action,case_id,evidence_id,at,sha256,md5,details,
                             previous_hash,event_hash) VALUES
           (:seq,:actor_id,:action,:case_id,:evidence_id,:at,:sha256,:md5,:details,
            :previous_hash,:event_hash)""",
        {**event, "event_hash": digest},
    )
    return digest


def verify_ledger(db: sqlite3.Connection) -> tuple[int, str]:
    """Replay the chain and return the final sequence and digest."""
    head = GENESIS
    sequence = 0
    for row in db.execute("SELECT * FROM audit ORDER BY seq"):
        event = dict(row)
        observed = event.pop("event_hash")
        calculated = hashlib.sha256(canonical(event).encode()).hexdigest()
        if event["seq"] != sequence + 1 or event["previous_hash"] != head or observed != calculated:
            raise ValueError(f"Invalid audit chain at event {event['seq']}")
        sequence, head = event["seq"], observed
    return sequence, head
