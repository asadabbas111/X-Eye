"""Connected public worker with independent source failures and versioned captures."""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path

from .config import Config, REGISTRY
from .connectors import connectors
from .db import PublicDB
from .domain import PublicDoc, outbound_terms, snapshot, stamp, validate_doc, write_snapshot
from .http import FetchError, Transport


class Collector:
    """Operate purely on the public directory and approved source endpoints."""

    def __init__(self, configuration: Config, agent=None, sleeper=time.sleep) -> None:
        self.config = configuration
        self.db = PublicDB(configuration)
        self.db.initialize()
        self.transport = Transport(self.db, agent, sleeper)
        self.sources = connectors(self.db, self.transport)

    def refresh(self, query: str | None = None, selected: set[str] | None = None) -> tuple[dict, Path]:
        if query:
            query = outbound_terms(query)
        for connector in self.sources:
            source = connector.source
            if selected and source.name not in selected:
                continue
            if source.requires_contact and not self.config.contact:
                self.db.status(source.name, "skipped_contact", "Set a real operator contact for Wikimedia.", "unknown", 0)
                continue
            if not source.portability and not self.config.noncommercial:
                self.db.status(source.name, "skipped_license", "Non-commercial feed is disabled.", "unknown", 0)
                continue
            # Live topic requests do not force high-volume refreshes of already cached bulk feeds.
            if query and not source.requires_contact and self.db.cached(source.name, source.url):
                continue
            try:
                state, amount = connector.refresh(query)
                if state != "partial":
                    self.db.status(source.name, state, "Cache retained." if state == "not_modified" else "Collected.",
                                   connector.last_robots, amount)
            except FetchError as error:
                self.db.status(source.name, error.state, error.detail, error.robots, 0)
            except (KeyError, ValueError, OSError, TypeError, OverflowError, MemoryError) as error:
                self.db.status(source.name, "unavailable", type(error).__name__, connector.last_robots, 0)
        stats = {row["source"]: {key: row[key] for key in ("state", "detail", "robots", "checked_at", "records")}
                 for row in self.db.health()["sources"]}
        unique: dict[tuple[str, str], PublicDoc] = {}
        for payload in self.db.cache_records():
            item = validate_doc(payload)
            if item.portable or self.config.noncommercial:
                unique.setdefault((item.source, item.url), item)
        retained = sorted(unique.values(), key=lambda item: (item.category in {"incident", "report"}, item.retrieved_at),
                          reverse=True)[:self.config.max_docs]
        bundle = snapshot(retained, stats, portable=not self.config.noncommercial)
        return bundle, write_snapshot(self.config.snapshots, bundle)

    def process_one(self) -> bool:
        job = self.db.claim()
        if job is None:
            return False
        try:
            bundle, _ = self.refresh(job["query"])
            outcome = "complete" if bundle["records"] else "degraded"
            detail = f"{len(bundle['records'])} cached public documents."
            identifier = bundle["id"]
        except (ValueError, OSError, sqlite3.Error) as error:
            outcome, detail, identifier = "failed", type(error).__name__, None
        with self.db.connect(write=True) as db:
            db.execute("""UPDATE refresh_requests SET status=?,updated_at=?,snapshot_id=?,detail=?,lease_until=NULL,
                          lease_token=NULL WHERE id=? AND lease_token=?""",
                       (outcome, stamp(), identifier, detail, job["id"], job["lease_token"]))
        return True

    def serve(self, interval: int) -> None:
        """Run an explicit local scheduler and serve connected lookup requests."""
        while True:
            try:
                self.db.schedule(max(interval, self.config.min_refresh_seconds))
                if self.process_one():
                    continue
            except (sqlite3.OperationalError, OSError):
                pass
            time.sleep(2)
