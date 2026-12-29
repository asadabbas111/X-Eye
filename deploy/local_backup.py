"""Verify and copy a stopped X-Eye workspace without overwriting a destination."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sqlite3
from pathlib import Path

from xeye.config import Settings
from xeye.store import Store, verify_ledger
from xeye.vault import Digests, Vault, stream_hash


def verify(home: Path) -> dict[str, int]:
    """Verify the custody ledger and read-only originals using workspace-local keys."""
    key = home / "vault-key"
    previous = os.environ.get("XEYE_VAULT_KEY_FILE")
    if key.is_file():
        os.environ["XEYE_VAULT_KEY_FILE"] = str(key)
    else:
        os.environ.pop("XEYE_VAULT_KEY_FILE", None)
    try:
        store = Store(Settings(home / "data"))
        vault = Vault(store)
        with sqlite3.connect(store.path.as_uri() + "?mode=ro", uri=True) as db:
            db.row_factory = sqlite3.Row
            sequence, _ = verify_ledger(db)
            cases = db.execute("SELECT count(*) FROM cases").fetchone()[0]
            receipts = db.execute("SELECT count(*) FROM evidence").fetchone()[0]
            originals = db.execute("SELECT sha256,md5,byte_count FROM blobs ORDER BY sha256").fetchall()
        for row in originals:
            expected = Digests(*row)
            with vault.open_original(expected) as handle:
                if stream_hash(handle, maximum=expected.byte_count) != expected:
                    raise ValueError(f"Original verification failed: {expected.sha256}")
        return {"cases": cases, "receipts": receipts, "originals": len(originals), "audit_entries": sequence}
    finally:
        if previous is None:
            os.environ.pop("XEYE_VAULT_KEY_FILE", None)
        else:
            os.environ["XEYE_VAULT_KEY_FILE"] = previous


def inventory(home: Path) -> dict[str, str]:
    """Hash contents and reject links in a recovery copy."""
    entries = {}
    for path in sorted(home.rglob("*")):
        if path.is_symlink() or path.is_junction():
            raise ValueError(f"Links are not allowed in a backup: {path.name}")
        if path.is_file() and path != home / "backup-manifest.json" and not path.name.endswith("-shm"):
            with path.open("rb") as handle:
                entries[path.relative_to(home).as_posix()] = hashlib.file_digest(handle, "sha256").hexdigest()
    return entries


def main() -> None:
    """The source must be stopped. A restore always targets a fresh directory."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("backup", "restore", "verify"))
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path, nargs="?")
    args = parser.parse_args()
    source = args.source.resolve(strict=True)
    if args.operation == "verify":
        print(json.dumps(verify(source)))
        return
    if args.destination is None:
        parser.error("A fresh destination is required")
    destination = args.destination.resolve()
    if destination.is_relative_to(source) or destination.exists():
        parser.error("Use a new destination outside the source")
    inventory(source)
    if args.operation == "restore":
        manifest = json.loads((source / "backup-manifest.json").read_text(encoding="utf-8"))
        if manifest != inventory(source):
            parser.error("Backup manifest verification failed")
    before = verify(source)
    if args.operation == "restore":
        shutil.copytree(source, destination, ignore=shutil.ignore_patterns("backup-manifest.json"))
    else:
        shutil.copytree(source, destination, ignore=shutil.ignore_patterns(
            "scratch", "staging", "processes.json", "*.log", "backup-manifest.json", "*-shm",
        ))
    after = verify(destination)
    if before != after:
        raise ValueError("The verification totals changed during recovery")
    if args.operation == "backup":
        (destination / "backup-manifest.json").write_text(json.dumps(inventory(destination), indent=2), encoding="utf-8")
    print(json.dumps(after))


if __name__ == "__main__":
    main()
