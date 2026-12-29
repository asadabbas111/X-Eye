"""Storage for public-only snapshots, shared collection jobs and request logging."""

from __future__ import annotations

import json
import sqlite3
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4

from .config import Config, SOURCES
from .domain import canonical, stamp, text_sha


class PublicDB:
    """Use a separate database with no case, evidence, or session tables."""

    def __init__(self, options: Config) -> None:
        self.options = options
        self.path = options.root / "research.sqlite3"

    @contextmanager
    def connect(self, write: bool = False) -> Iterator[sqlite3.Connection]:
        db = sqlite3.connect(self.path, timeout=12, isolation_level=None)
        db.row_factory = sqlite3.Row
        try:
            db.execute("PRAGMA foreign_keys=ON")
            if write:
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
        self.options.root.mkdir(parents=True, exist_ok=True)
        with self.connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript(Path(__file__).with_name("schema.sql").read_text(encoding="utf-8"))

    def request(self, source: str, url: str, state: str, http: int | None = None) -> None:
        """Persist every real HTTP attempt and policy gate without raw query strings."""
        parts = urlsplit(url)
        with self.connect(write=True) as db:
            db.execute("INSERT INTO request_log(source,host_path,query_sha256,at,state,http_status) VALUES(?,?,?,?,?,?)",
                       (source, parts.netloc + parts.path, text_sha(parts.query) if parts.query else None, stamp(), state, http))

    def status(self, source: str, state: str, detail: str, robots: str, records: int) -> None:
        with self.connect(write=True) as db:
            db.execute("""INSERT INTO source_status VALUES(?,?,?,?,?,?) ON CONFLICT(source) DO UPDATE SET
                          state=excluded.state,detail=excluded.detail,robots=excluded.robots,
                          checked_at=excluded.checked_at,records=excluded.records""",
                       (source, state, detail[:180], robots, stamp(), records))

    def health(self) -> dict:
        rows, snapshot_state = {}, None
        if self.path.is_file():
            with self.connect() as db:
                rows = {row["source"]: dict(row) for row in db.execute("SELECT * FROM source_status")}
                count = db.execute("SELECT count(*) FROM public_docs WHERE active=1").fetchone()[0]
                recent = db.execute("SELECT * FROM imported_snapshots ORDER BY imported_at DESC,id DESC LIMIT 1").fetchone()
                if recent:
                    snapshot_state = {**dict(recent), "indexed": count}
        return {
            "sources": [{**source.public_policy(), **rows.get(source.name, {
                "state": "not_checked", "detail": "No check has run in this workspace.",
                "robots": "unknown", "checked_at": None, "records": 0,
            })} for source in SOURCES],
            "snapshot": snapshot_state,
        }

    def cached(self, source: str, url: str) -> sqlite3.Row | None:
        with self.connect() as db:
            return db.execute("SELECT * FROM response_cache WHERE source=? AND key=?",
                              (source, text_sha(url))).fetchone()

    def save_cache(self, source: str, url: str, etag: str | None, modified: str | None,
                   response_hash: str, fetched: str, records: list[dict]) -> None:
        """Store only the source-approved projection; preserve validators for 304."""
        with self.connect(write=True) as db:
            db.execute("""INSERT OR REPLACE INTO response_cache VALUES(?,?,?,?,?,?,?)""",
                       (source, text_sha(url), etag, modified, response_hash, fetched, canonical(records).decode()))
            if source in {"wikipedia", "wikidata"}:
                db.execute("""DELETE FROM response_cache WHERE source=? AND key IN (
                              SELECT key FROM response_cache WHERE source=? ORDER BY fetched_at DESC,key
                              LIMIT -1 OFFSET 60)""", (source, source))

    def cache_records(self, source: str | None = None) -> Iterator[dict]:
        with self.connect() as db:
            query = "SELECT records FROM response_cache" + (" WHERE source=?" if source else "") + " ORDER BY fetched_at DESC,key"
            rows = db.execute(query, (source,) if source else ()).fetchall()
        for row in rows:
            yield from json.loads(row["records"])

    def queue(self, query: str | None, limit: int = 8) -> str:
        with self.connect(write=True) as db:
            if db.execute("SELECT count(*) FROM refresh_requests WHERE status IN ('queued','running')").fetchone()[0] >= limit:
                raise ValueError("The public refresh queue is full.")
            identifier = uuid4().hex
            now = stamp()
            db.execute("INSERT INTO refresh_requests VALUES(?,?,'queued',?,?,NULL,NULL,NULL,NULL)",
                       (identifier, query, now, now))
        return identifier

    def claim(self) -> sqlite3.Row | None:
        now = time.time()
        with self.connect(write=True) as db:
            db.execute("""UPDATE refresh_requests SET status='queued',detail='collector lease expired',
                          updated_at=?,lease_until=NULL,lease_token=NULL WHERE status='running' AND lease_until<=?""",
                       (stamp(), now))
            row = db.execute("SELECT id FROM refresh_requests WHERE status='queued' ORDER BY created_at,id LIMIT 1").fetchone()
            if row is None:
                return None
            db.execute("""UPDATE refresh_requests SET status='running',updated_at=?,lease_until=?,lease_token=?
                          WHERE id=?""", (stamp(), now + 1800, uuid4().hex, row["id"]))
            return db.execute("SELECT * FROM refresh_requests WHERE id=?", (row["id"],)).fetchone()

    def schedule(self, interval: int) -> bool:
        """Persist one scheduled job and its next due time atomically."""
        now = time.time()
        with self.connect(write=True) as db:
            row = db.execute("SELECT next_at FROM schedule WHERE name='catalogs'").fetchone()
            if row and row["next_at"] > now:
                return False
            pending = db.execute("""SELECT 1 FROM refresh_requests WHERE query IS NULL
                                AND status IN ('queued','running') LIMIT 1""").fetchone()
            if pending is None:
                date = stamp()
                db.execute("""INSERT INTO refresh_requests VALUES(?,NULL,'queued',?,?,NULL,NULL,NULL,NULL)""",
                           (uuid4().hex, date, date))
            db.execute("INSERT OR REPLACE INTO schedule VALUES('catalogs',?)", (now + interval,))
        return pending is None
