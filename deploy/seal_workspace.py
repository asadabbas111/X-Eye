"""Encrypt a stopped legacy vault after verifying every original and its backup."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import tempfile

from xeye.config import Settings
from xeye.store import Store, audit
from xeye.vault import Digests, Vault, _seal

from .local_backup import verify


def migrate(home: Path, previous: Path) -> dict[str, int]:
    """Stage the complete encrypted representation before switching directories."""
    key_file = home / "vault-key"
    os.environ["XEYE_VAULT_KEY_FILE"] = str(key_file)
    store = Store(Settings(home / "data"))
    vault = Vault(store)
    if not vault.key:
        raise ValueError("The existing workspace vault key is required.")
    before = verify(home)
    old_root = vault.settings.vault
    if previous.exists() or previous.is_relative_to(home):
        raise ValueError("Choose a fresh previous-vault path outside the live workspace.")
    if previous.parent.stat().st_dev != old_root.stat().st_dev:
        raise ValueError("The previous-vault path must be on the same drive.")
    with store.connect() as db:
        entries = [Digests(*row) for row in db.execute("SELECT sha256,md5,byte_count FROM blobs")]
    live_blobs = {path for path in old_root.glob("*/*") if path.is_file() and path.parent.name != "staging"}
    if live_blobs != {vault.blob_path(item.sha256) for item in entries}:
        raise ValueError("Reconcile untracked vault files before migrating.")
    staged = Path(tempfile.mkdtemp(prefix="vault-reseal-", dir=old_root.parent))
    (staged / "staging").mkdir(mode=0o700)
    for item in entries:
        old = vault.blob_path(item.sha256)
        with vault.open_original(item) as original:
            plain = original.read(item.byte_count + 1)
        new = staged / old.relative_to(old_root)
        new.parent.mkdir(mode=0o700, exist_ok=True)
        with new.open("xb") as handle:
            handle.write(_seal(plain, vault.key))
            handle.flush()
            os.fsync(handle.fileno())
        new.chmod(0o400)

    os.rename(old_root, previous)
    prior_flag = os.environ.get("XEYE_REQUIRE_ENCRYPTION")
    try:
        os.rename(staged, old_root)
        os.environ["XEYE_REQUIRE_ENCRYPTION"] = "1"
        after = verify(home)
        if before != after:
            raise ValueError("Vault migration changed forensic verification totals.")
        with store.connect(write=True) as db:
            audit(db, None, "vault.storage_encrypted",
                  details={"originals": after["originals"], "method": "AES-256-GCM"})
        return after
    except BaseException:
        if old_root.exists():
            os.rename(old_root, staged)
        os.rename(previous, old_root)
        raise
    finally:
        if prior_flag is None:
            os.environ.pop("XEYE_REQUIRE_ENCRYPTION", None)
        else:
            os.environ["XEYE_REQUIRE_ENCRYPTION"] = prior_flag


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("workspace", type=Path)
    parser.add_argument("previous_vault", type=Path)
    flags = parser.parse_args()
    print(json.dumps(migrate(flags.workspace.resolve(strict=True), flags.previous_vault.resolve())))
