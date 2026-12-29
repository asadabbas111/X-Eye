"""Public collector, local index worker, and offline research commands."""

from __future__ import annotations

import argparse
import json
import sqlite3
import time
from pathlib import Path

from .config import Config, REGISTRY
from .db import PublicDB
from .domain import outbound_terms

DEMO = Path(__file__).resolve().parents[1] / "knowledge" / "demo.json"


def main() -> None:
    cmd = argparse.ArgumentParser(description=__doc__)
    cmd.add_argument("--public-dir", type=Path)
    commands = cmd.add_subparsers(dest="action", required=True)
    collect = commands.add_parser("collector")
    collect.add_argument("--once", action="store_true")
    collect.add_argument("--every-hours", type=float, default=24)
    collect.add_argument("--source", choices=tuple(REGISTRY), action="append")
    collect.add_argument("--public-topic")
    index = commands.add_parser("index")
    index.add_argument("snapshot", type=Path, nargs="?")
    index.add_argument("--watch", action="store_true")
    index.add_argument("--demo", action="store_true")
    search = commands.add_parser("search")
    search.add_argument("query")
    search.add_argument("--include-references", action="store_true")
    search.add_argument("--limit", type=int, default=5, choices=range(1, 21))
    commands.add_parser("status")
    args = cmd.parse_args()
    location = args.public_dir.resolve() if args.public_dir else None
    options = Config.env(location)
    db = PublicDB(options)
    db.initialize()
    try:
        if args.action == "collector":
            from .collector import Collector

            collector = Collector(options)
            if args.once:
                topic = outbound_terms(args.public_topic) if args.public_topic else None
                bundle, path = collector.refresh(topic, set(args.source) if args.source else None)
                print(json.dumps({"snapshot": str(path), "records": len(bundle["records"]),
                                  "statuses": bundle["statuses"]}, indent=2))
            else:
                if args.public_topic or args.source or args.every_hours < 1:
                    cmd.error("Use selection and topic options with --once. Scheduled interval is at least one hour.")
                collector.serve(int(args.every_hours * 3600))
        elif args.action == "index":
            from .search import HybridSearch

            service = HybridSearch(db)
            if args.demo and args.snapshot:
                cmd.error("Select the included demo or one snapshot path.")
            path = DEMO if args.demo else args.snapshot
            if path:
                identity, records = service.index(path)
                print(f"Indexed {records} source records from {identity}.", flush=True)
            if args.watch:
                while True:
                    service.serve_indexing(sorted(options.snapshots.glob("*.json")))
                    time.sleep(5)
            elif not path:
                cmd.error("Specify a snapshot, --demo, or --watch.")
        elif args.action == "search":
            from .search import HybridSearch

            result = HybridSearch(db).search(args.query, args.limit, cases_only=not args.include_references)
            print(json.dumps(result, indent=2, ensure_ascii=True))
        else:
            print(json.dumps(db.health(), indent=2))
    except (ValueError, OSError, sqlite3.Error, KeyError) as error:
        cmd.error(str(error) or type(error).__name__)
    except KeyboardInterrupt:
        return


if __name__ == "__main__":
    main()
