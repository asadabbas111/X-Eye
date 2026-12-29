"""Ed25519-signed audit checkpoints for independently retained copies."""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .store import GENESIS, Store, canonical, utcnow, verify_ledger


def keygen(private_path: Path, public_path: Path) -> None:
    """Create a new signing keypair without overwriting any existing file."""
    if private_path.resolve() == public_path.resolve() or private_path.exists() or public_path.exists():
        raise ValueError("Choose two new, separate files for the audit signing keypair.")
    key = Ed25519PrivateKey.generate()
    descriptor = os.open(private_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as private:
        private.write(key.private_bytes_raw())
    with public_path.open("xb") as public:
        public.write(key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw,
        ))


def create_checkpoint(store: Store, private_path: Path, destination: Path) -> dict[str, str | int]:
    """Verify the chain locally and sign its current head with an external key."""
    with store.connect() as db:
        sequence, head = verify_ledger(db)
    event = {"sequence": sequence, "head": head, "at": utcnow(), "format": "xeye-ed25519-v1"}
    key = Ed25519PrivateKey.from_private_bytes(private_path.read_bytes())
    signature = base64.b64encode(key.sign(canonical(event).encode())).decode()
    with destination.open("x", encoding="utf-8") as handle:
        handle.write(canonical({"checkpoint": event, "signature": signature}) + "\n")
    return event


def verify_checkpoint(store: Store, public_path: Path, checkpoint: Path) -> tuple[int, str]:
    """Verify an externally retained signature and its historical ledger prefix."""
    saved = json.loads(checkpoint.read_text(encoding="utf-8"))
    event = saved["checkpoint"]
    signature = base64.b64decode(saved["signature"], validate=True)
    public = Ed25519PublicKey.from_public_bytes(public_path.read_bytes())
    public.verify(signature, canonical(event).encode())
    if event["format"] != "xeye-ed25519-v1" or type(event["sequence"]) is not int or event["sequence"] < 0:
        raise ValueError("Invalid audit checkpoint")
    with store.connect() as db:
        head = verify_ledger(db)
        if event["sequence"]:
            record = db.execute("SELECT event_hash FROM audit WHERE seq=?", (event["sequence"],)).fetchone()
            anchored = record["event_hash"] if record else None
        else:
            anchored = GENESIS
    if anchored != event["head"]:
        raise ValueError("The retained checkpoint does not match this ledger")
    return head
