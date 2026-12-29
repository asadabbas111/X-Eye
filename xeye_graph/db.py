"""Local PostgreSQL adjacency storage with a SQLite-compatible demo backend."""

from __future__ import annotations

import os
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

SCHEMA = Path(__file__).with_name("schema.sql")
WRITE_LOCK = 5381864234050364745


class Session:
    """Normalize DB-API placeholders and named result columns."""

    def __init__(self, raw: Any, postgres: bool) -> None:
        self.raw, self.postgres = raw, postgres

    def execute(self, sql: str, args=()):
        """Execute one parameterized statement."""
        return self.raw.execute(sql.replace("?", "%s") if self.postgres else sql, args)

    def many(self, sql: str, rows) -> None:
        """Bulk-write parameter sets without interpolating data."""
        with self.raw.cursor() if self.postgres else _sqlite_cursor(self.raw) as cursor:
            cursor.executemany(sql.replace("?", "%s") if self.postgres else sql, rows)

    def set_query(self) -> str:
        """SQL expression decoding a JSON list to a single column."""
        return ("SELECT json_array_elements_text(CAST(? AS json)) AS value" if self.postgres
                else "SELECT value FROM json_each(?)")


@contextmanager
def _sqlite_cursor(raw) -> Iterator:
    cursor = raw.cursor()
    try:
        yield cursor
    finally:
        cursor.close()


class GraphDB:
    """Persist derived graph and review records in a dedicated local database."""

    def __init__(self, path: Path, dsn: str = "") -> None:
        self.path, self.dsn = path, dsn
        if dsn:
            try:
                from psycopg.conninfo import conninfo_to_dict
                options = conninfo_to_dict(dsn)
            except ImportError:
                # Keep configuration validation available on hosts without libpq.
                options = dict(part.split("=", 1) for part in dsn.split() if "=" in part)
            allowed = {"127.0.0.1", "::1"} | {h.strip() for h in os.getenv("XEYE_GRAPH_ALLOWED_HOSTS", "").split(",") if h.strip()}
            if (options.get("host") not in allowed or
                    options.keys() & {"hostaddr", "service", "options"}):
                raise ValueError("PostgreSQL host is not in XEYE_GRAPH_ALLOWED_HOSTS.")
            self.options = {**options, "connect_timeout": "5"}
            if options.get("host") in {"127.0.0.1", "::1"}:
                self.options["hostaddr"] = options["host"]

    @classmethod
    def configured(cls, root: Path) -> GraphDB:
        """Load the local graph backend from workspace configuration."""
        return cls(root / "phase5-graph.sqlite3", os.getenv("XEYE_GRAPH_DSN", ""))

    @contextmanager
    def connect(self, write: bool = False) -> Iterator[Session]:
        """Use a transaction, serializing graph writers across worker processes."""
        if self.dsn:
            import psycopg
            from psycopg.rows import dict_row

            with psycopg.connect(**self.options, row_factory=dict_row) as raw:
                db = Session(raw, True)
                if write:
                    db.execute("SELECT pg_advisory_xact_lock(?)", (WRITE_LOCK,))
                else:
                    db.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                yield db
            return

        raw = sqlite3.connect(self.path, timeout=20, isolation_level=None)
        raw.row_factory = sqlite3.Row
        raw.execute("PRAGMA foreign_keys=ON")
        try:
            raw.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield Session(raw, False)
            raw.commit()
        except BaseException:
            raw.rollback()
            raise
        finally:
            raw.close()

    def initialize(self) -> None:
        """Install the baseline schema idempotently and validate its version."""
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if not self.dsn:
            with sqlite3.connect(self.path, timeout=20) as raw:
                raw.execute("PRAGMA journal_mode=WAL")
        with self.connect(write=True) as db:
            for statement in SCHEMA.read_text(encoding="utf-8").split(";"):
                if statement.strip():
                    db.execute(statement)
            db.execute("INSERT INTO graph_meta VALUES('schema','1') ON CONFLICT(key) DO NOTHING")
            if db.execute("SELECT value FROM graph_meta WHERE key='schema'").fetchone()["value"] != "1":
                raise RuntimeError("Unsupported graph schema version")
