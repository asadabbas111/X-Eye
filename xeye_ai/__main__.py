"""Offline analysis worker, registry validation and numeric feedback export."""

from __future__ import annotations

import argparse
import json
import logging
import sqlite3
import time
from pathlib import Path

from xeye.config import Settings
from xeye.store import Store, canonical, log

from .engine import load_registry
from .service import AnalysisWorker, model_root


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    worker = actions.add_parser("worker")
    worker.add_argument("--drain", action="store_true")
    actions.add_parser("verify-models")
    export = actions.add_parser("export-feedback")
    export.add_argument("path", type=Path)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    if args.action == "verify-models":
        print(canonical({name: item["version"] for name, item in load_registry(model_root()).items()}))
        return
    store = Store(Settings.from_env())
    store.initialize()
    if args.action == "export-feedback":
        with store.connect() as db, args.path.open("x", encoding="utf-8") as file:
            rows = [{"features": json.loads(row["features"]), "relevant": row["relevant"]}
                    for row in db.execute("SELECT relevant,features FROM ai_triage_feedback ORDER BY at,run_id")]
            json.dump(rows, file, indent=2)
            print(f"Exported {len(rows)} local numeric feedback rows.")
        return
    process = AnalysisWorker(store)
    try:
        while True:
            try:
                if process.process_one():
                    continue
            except sqlite3.OperationalError:
                log("ai.database_unavailable")
            if args.drain:
                break
            time.sleep(.6)
    except KeyboardInterrupt:
        return


if __name__ == "__main__":
    main()
