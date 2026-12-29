"""Durable incremental graph worker and offline public snapshot bridge."""

from __future__ import annotations

import sqlite3

import time
from contextlib import suppress

from xeye.store import Store, log
from xeye_research.db import PublicDB

from .project import Projector, public_documents
from .service import Correlator


class Worker:
    """Index completed jobs using a transactional outbox in the evidence database."""

    def __init__(self, source: Store, public: PublicDB, correlator: Correlator, *, demo: bool = True) -> None:
        self.source, self.public, self.correlator = source, public, correlator
        self.projector = Projector(source)
        self.demo = demo

    def update_public(self) -> dict:
        """Import the already-local public corpus and retire removed records."""
        identity, docs = public_documents(self.public, self.demo)
        with self.correlator.db.connect() as db:
            values = {row["key"]: row["value"] for row in db.execute(
                "SELECT * FROM graph_meta WHERE key IN ('public_snapshot','scoring')")}
        if values.get("public_snapshot") == identity and values.get("scoring") == self.correlator.scoring_key:
            return {"updated": 0, "candidate_pairs": 0, "links": 0}
        profiles = [self.projector.public(doc) for doc in docs]
        for start in range(0, len(profiles), 32):
            self.projector.encode_many(profiles[start:start + 32])
        with self.source.connect(write=True) as session:
            hashes: dict[str, bool] = {}
            return self.correlator.update(profiles, public_snapshot=identity,
                                          verify_peer=lambda profile: self.projector.verify_peer(profile, session, hashes))

    def enqueue_existing(self) -> None:
        """Re-project historical uploaded cases after a model/configuration change."""
        with self.source.connect(write=True) as db:
            db.execute("""INSERT INTO graph_outbox(case_id) SELECT id FROM cases WHERE 1
                          ON CONFLICT(case_id) DO UPDATE SET generation=generation+1,updated_at=CURRENT_TIMESTAMP,
                          available_at=0,attempts=0,error=NULL""")

    def process_one(self) -> bool:
        """Claim one case with a lease, then commit once against its current generation."""
        with self.source.connect(write=True) as db:
            row = db.execute("""SELECT * FROM graph_outbox WHERE available_at<=?
                            ORDER BY updated_at,case_id LIMIT 1""", (time.time(),)).fetchone()
            if not row:
                return False
            lease = time.time() + 900
            db.execute("UPDATE graph_outbox SET available_at=? WHERE case_id=?", (lease, row["case_id"]))
        try:
            current = self.projector.uploaded(row["case_id"], self.correlator.fuzzy)
            self.projector.encode_many([current])
            with self.source.connect(write=True) as db:
                live = db.execute("SELECT generation,available_at FROM graph_outbox WHERE case_id=?",
                                  (row["case_id"],)).fetchone()
                if not live or live["generation"] != row["generation"] or live["available_at"] != lease or lease <= time.time():
                    return True
                hashes = {item.citation["sha256"]: True for item in current.items if item.kind == "evidence"}
                outcome = self.correlator.update([current],
                                                 verify_peer=lambda peer: self.projector.verify_peer(peer, db, hashes))
                db.execute("DELETE FROM graph_outbox WHERE case_id=?", (row["case_id"],))
                log("graph.updated", case=row["case_id"], **outcome)
        except Exception as error:
            retry = min(1800, 2 ** min(row["attempts"] + 1, 11))
            with self.source.connect(write=True) as db:
                db.execute("""UPDATE graph_outbox SET attempts=attempts+1,available_at=?,error=?
                              WHERE case_id=? AND generation=? AND available_at=?""",
                           (time.time() + retry, type(error).__name__, row["case_id"], row["generation"], lease))
            log("graph.failed", case=row["case_id"], failure=type(error).__name__, retry_seconds=retry)
        return True

    def publish_alerts(self) -> int:
        """Create idempotent in-app alerts for newly scored matching cases."""
        import json
        import hashlib
        from xeye.store import uid, utcnow
        with self.correlator.db.connect() as graph:
            rows = graph.execute("SELECT id,a,b,score,explanation FROM graph_links ORDER BY id").fetchall()
        created = 0
        with self.source.connect(write=True) as db:
            for row in rows:
                report = json.loads(row["explanation"])
                for case_id in (row["a"], row["b"]):
                    if case_id.startswith("public:"):
                        continue
                    if not db.execute("SELECT 1 FROM cases WHERE id=?",(case_id,)).fetchone():
                        continue
                    reference = row["id"] + ":" + hashlib.sha256(row["explanation"].encode()).hexdigest()[:24]
                    created += db.execute("INSERT INTO notifications VALUES(?,?,?,?,?) ON CONFLICT(case_id,reference) DO NOTHING",
                        (uid(),case_id,reference,"Possible relationship score " + str(round(row["score"],1)),utcnow())).rowcount
        return created

    def serve(self) -> None:
        """Keep graph work independent of HTTP requests and connected collection."""
        next_public = 0.
        with suppress(KeyboardInterrupt):
            while True:
                if time.monotonic() >= next_public:
                    try:
                        result = self.update_public()
                        if result["updated"]:
                            log("graph.public_updated", **result)
                    except Exception as error:
                        log("graph.public_update_failed", failure=type(error).__name__)
                    next_public = time.monotonic() + 60
                try:
                    self.publish_alerts()
                    if not self.process_one():
                        time.sleep(.5)
                except sqlite3.OperationalError as error:
                    log("graph.storage_retry", code=getattr(error, "sqlite_errorname", "unknown"))
                    time.sleep(2)
