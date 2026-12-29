"""CLI for local workspace administration and queue processing."""

from __future__ import annotations

import argparse
import getpass
import logging
import sqlite3
from pathlib import Path

from cryptography.exceptions import InvalidSignature

from .auth import Actor, add_user
from .checkpoint import create_checkpoint, keygen, verify_checkpoint
from .config import Settings
from .legacy import import_phase1
from .store import Store, canonical, verify_ledger
from .worker import Worker


def main() -> None:
    """Run one offline administration or worker action."""
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    account = actions.add_parser("add-user")
    account.add_argument("username")
    account.add_argument("--admin", action="store_true")
    worker = actions.add_parser("worker")
    worker.add_argument("--drain", action="store_true")
    actions.add_parser("verify-audit")
    signing = actions.add_parser("checkpoint-keygen")
    signing.add_argument("private", type=Path)
    signing.add_argument("public", type=Path)
    sign = actions.add_parser("checkpoint")
    sign.add_argument("private", type=Path)
    sign.add_argument("destination", type=Path)
    verify = actions.add_parser("verify-checkpoint")
    verify.add_argument("public", type=Path)
    verify.add_argument("checkpoint", type=Path)
    migration = actions.add_parser("import-phase1")
    migration.add_argument("source", type=Path)
    migration.add_argument("--as-user", required=True)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    try:
        if args.action == "checkpoint-keygen":
            keygen(args.private, args.public)
            return
        store = Store(Settings.from_env())
        store.initialize()
        if args.action == "add-user":
            password = getpass.getpass("Local password: ")
            if password != getpass.getpass("Confirm password: "):
                parser.error("Passwords differ.")
            print(add_user(store, args.username, password, args.admin).username)
        elif args.action == "worker":
            process = Worker(store)
            if args.drain:
                while process.process_one():
                    pass
            else:
                process.serve()
        elif args.action == "verify-audit":
            with store.connect() as db:
                print(canonical(verify_ledger(db)))
        elif args.action == "checkpoint":
            print(canonical(create_checkpoint(store, args.private, args.destination)))
        elif args.action == "verify-checkpoint":
            print(canonical(verify_checkpoint(store, args.public, args.checkpoint)))
        elif args.action == "import-phase1":
            with store.connect() as db:
                row = db.execute("SELECT * FROM users WHERE username=? AND admin=1",
                                 (args.as_user.strip().casefold(),)).fetchone()
            if row is None:
                parser.error("A provisioned local administrator is required.")
            result = import_phase1(store, args.source, Actor(row["id"], row["username"], True))
            print(canonical(result))
            if result["errors"]:
                raise SystemExit(2)
    except (ValueError, OSError, sqlite3.Error, InvalidSignature) as error:
        parser.error(str(error) or type(error).__name__)
    except KeyboardInterrupt:
        return


if __name__ == "__main__":
    main()
