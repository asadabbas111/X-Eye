"""Run the local correlation worker or emit labeled synthetic graph fixtures."""

from __future__ import annotations

import argparse
import json
import logging
import os
from pathlib import Path

from xeye.config import Settings
from xeye.store import Store
from xeye_research.config import Config
from xeye_research.db import PublicDB

from .db import GraphDB
from .service import DEFAULT_MODEL, Correlator
from .signals import RULE_PATH, Rules
from .synthetic import network
from .worker import Worker


def main() -> None:
    """Dispatch CLI jobs using the existing workspace and explicit model settings."""
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    worker = commands.add_parser("worker")
    worker.add_argument("--once", action="store_true", help="Refresh the public corpus and drain all ready case jobs")
    worker.add_argument("--rebuild", action="store_true", help="Re-project historical cases after a model/configuration change")
    worker.add_argument("--no-demo", action="store_true")
    worker.add_argument("--baseline", action="store_true")
    worker.add_argument("--model", type=Path, default=Path(os.getenv("XEYE_LINK_MODEL", DEFAULT_MODEL)))
    worker.add_argument("--rules", type=Path, default=Path(os.getenv("XEYE_CORRELATION_RULES", RULE_PATH)))
    generate = commands.add_parser("generate")
    generate.add_argument("--nodes", type=int, default=100)
    generate.add_argument("--seed", type=int, default=451)
    generate.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "generate":
        if not 1 <= args.nodes <= 100_000:
            parser.error("Use a node target from 1 to 100000.")
        profiles, expected = network(args.nodes, args.seed)
        args.out.write_text(json.dumps({"profiles": [item.payload() for item in profiles], "planted": sorted(expected)}),
                            encoding="utf-8")
        return
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    settings = Settings.from_env()
    store, public, graph = Store(settings), PublicDB(Config.env()), GraphDB.configured(settings.root)
    store.initialize()
    public.initialize()
    graph.initialize()
    correlation = Correlator(graph, Rules(args.rules), None if args.baseline else args.model)
    process = Worker(store, public, correlation, demo=not args.no_demo)
    if args.rebuild:
        process.enqueue_existing()
    if args.once:
        print(json.dumps(process.update_public()))
        while process.process_one():
            pass
        process.publish_alerts()
    else:
        process.serve()


if __name__ == "__main__":
    main()
