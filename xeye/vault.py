"""Stream, publish and verify original bytes without handing originals to parsers."""

from __future__ import annotations

import hashlib
import os
import sqlite3
import tempfile
import time
import base64
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Iterator
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .auth import Actor, require_case
from .models import EvidenceError
from .store import Store, audit, canonical, uid, utcnow

CHUNK = 1024 * 1024
VAULT_MAGIC = b"XEYE-AESGCM-1\0"


def _vault_key() -> bytes | None:
    """Read an external 256-bit key; production can fail closed."""
    value = os.getenv("XEYE_VAULT_KEY", "")
    path = os.getenv("XEYE_VAULT_KEY_FILE", "")
    if path:
        value = Path(path).read_text(encoding="ascii").strip()
    if not value:
        if os.getenv("XEYE_REQUIRE_ENCRYPTION", "0") == "1":
            raise EvidenceError("vault_encryption_key_required")
        return None
    try:
        key = bytes.fromhex(value) if len(value) == 64 else base64.b64decode(value, validate=True)
    except ValueError as error:
        raise EvidenceError("invalid_vault_key") from error
    if len(key) != 32:
        raise EvidenceError("vault_key_must_be_32_bytes")
    return key


def _seal(plain: bytes, key: bytes) -> bytes:
    nonce = os.urandom(12)
    return VAULT_MAGIC + nonce + AESGCM(key).encrypt(nonce, plain, VAULT_MAGIC)


def _open(blob: bytes, key: bytes) -> bytes:
    if not blob.startswith(VAULT_MAGIC):
        raise EvidenceError("vault_encryption_header_missing")
    nonce = blob[len(VAULT_MAGIC):len(VAULT_MAGIC) + 12]
    return AESGCM(key).decrypt(nonce, blob[len(VAULT_MAGIC) + 12:], VAULT_MAGIC)


class _EncryptedWriter:
    def __init__(self, output: BinaryIO, key: bytes) -> None:
        nonce = os.urandom(12)
        self.output = output
        self.cipher = Cipher(algorithms.AES(key), modes.GCM(nonce)).encryptor()
        self.cipher.authenticate_additional_data(VAULT_MAGIC)
        output.write(VAULT_MAGIC + nonce)

    def write(self, data: bytes) -> int:
        self.output.write(self.cipher.update(data))
        return len(data)

    def finish(self) -> None:
        self.output.write(self.cipher.finalize() + self.cipher.tag)


@dataclass(frozen=True)
class Digests:
    """Dual digests and length computed from exactly the same byte stream."""

    sha256: str
    md5: str
    byte_count: int


def stream_hash(source: BinaryIO, target: BinaryIO | None = None, maximum: int | None = None) -> Digests:
    """Hash bytes and optionally copy them using a bounded memory buffer."""
    sha256 = hashlib.sha256()
    md5 = hashlib.md5(usedforsecurity=False)
    count = 0
    while chunk := source.read(CHUNK):
        count += len(chunk)
        if maximum is not None and count > maximum:
            raise EvidenceError("size_limit")
        sha256.update(chunk)
        md5.update(chunk)
        if target is not None:
            target.write(chunk)
    return Digests(sha256.hexdigest(), md5.hexdigest(), count)


def enqueue(db: sqlite3.Connection, evidence_id: str, actor_id: str, attempts: int) -> str:
    """Create a run request inside the current transaction."""
    job_id = uid()
    db.execute(
        """INSERT INTO jobs(id,evidence_id,run_as,status,max_attempts,available_at,created_at)
           VALUES(?,?,?,'queued',?,?,?)""",
        (job_id, evidence_id, actor_id, attempts, time.time(), utcnow()),
    )
    return job_id


def safe_filename(filename: str) -> str:
    """Reduce an untrusted upload name to bounded display metadata."""
    filename = filename.replace("\\", "/").rsplit("/", 1)[-1]
    filename = "".join(char for char in filename if char.isprintable()).strip()
    if filename in {"", ".", ".."} or len(filename) > 240:
        raise EvidenceError("invalid_filename")
    return filename


class Vault:
    """Content-addressed immutable originals and per-submission custody receipts."""

    def __init__(self, store: Store) -> None:
        self.store = store
        self.settings = store.settings
        self.key = _vault_key()

    def blob_path(self, sha256: str) -> Path:
        """Locate a blob using a validated, internally computed digest."""
        if len(sha256) != 64 or any(char not in "0123456789abcdef" for char in sha256):
            raise EvidenceError("invalid_digest")
        active = self.settings.vault / sha256[:2] / sha256
        if not self.settings.vault_write_dir or active.exists() or active.is_symlink():
            return active
        legacy = self.settings.root / "vault" / sha256[:2] / sha256
        try:
            if legacy.exists() or legacy.is_symlink():
                return legacy
        except PermissionError:
            # An inaccessible historical vault must not stop new receipts.
            pass
        return active

    @contextmanager
    def open_original(self, expected: Digests) -> Iterator[BinaryIO]:
        """Read legacy or authenticated originals through a bounded, read-only handle."""
        path = self.blob_path(expected.sha256)
        if path.is_symlink() or not path.is_file() or path.stat().st_mode & 0o222:
            raise EvidenceError("vault_original_missing_or_writable")
        stored_length = path.stat().st_size
        with path.open("rb") as source:
            if stored_length == expected.byte_count:
                if os.getenv("XEYE_REQUIRE_ENCRYPTION") == "1":
                    raise EvidenceError("vault_encryption_header_missing")
                yield source
                return
            if stored_length != expected.byte_count + len(VAULT_MAGIC) + 28:
                raise EvidenceError("integrity_mismatch")
            if self.key is None:
                raise EvidenceError("vault_encryption_key_required")
            if source.read(len(VAULT_MAGIC)) != VAULT_MAGIC:
                raise EvidenceError("vault_encryption_header_missing")
            nonce = source.read(12)
            start = source.tell()
            source.seek(-16, os.SEEK_END)
            tag = source.read(16)
            source.seek(start)
            with tempfile.TemporaryFile(dir=self.settings.root / "scratch") as contents:
                try:
                    cipher = Cipher(algorithms.AES(self.key), modes.GCM(nonce, tag)).decryptor()
                    cipher.authenticate_additional_data(VAULT_MAGIC)
                    remaining = expected.byte_count
                    while remaining:
                        chunk = source.read(min(CHUNK, remaining))
                        if not chunk:
                            raise EvidenceError("vault_integrity_mismatch")
                        contents.write(cipher.update(chunk))
                        remaining -= len(chunk)
                    contents.write(cipher.finalize())
                except (InvalidTag, ValueError) as error:
                    raise EvidenceError("vault_integrity_mismatch") from error
                contents.seek(0)
                yield contents

    def ingest(
        self, source: BinaryIO, filename: str, case_id: str, actor: Actor,
        *, batch_id: str | None = None, ordinal: int = 0, expected_sha: str | None = None,
        legacy_origin: str | None = None, evidence_id: str | None = None, public_source: dict | None = None,
    ) -> dict[str, str | int | None]:
        """Publish a new original or reuse identical bytes, then queue analysis."""
        filename = safe_filename(filename)
        with self.store.connect() as db:
            if require_case(db, actor, case_id, "investigator")["archived"]:
                raise EvidenceError("case_archived")
        handle = tempfile.NamedTemporaryFile(dir=self.settings.vault / "staging", delete=False)
        stage = Path(handle.name)
        try:
            with handle:
                if self.key:
                    encrypted = _EncryptedWriter(handle, self.key)
                    digest = stream_hash(source, encrypted, self.settings.max_upload)
                    encrypted.finish()
                else:
                    digest = stream_hash(source, handle, self.settings.max_upload)
                if not digest.byte_count:
                    raise EvidenceError("empty_file")
                if expected_sha is not None and digest.sha256 != expected_sha:
                    raise EvidenceError("legacy_hash_mismatch")
                handle.flush()
                os.fsync(handle.fileno())
            with self.store.connect(write=True) as db:
                if require_case(db, actor, case_id, "investigator")["archived"]:
                    raise EvidenceError("case_archived")
                if legacy_origin is not None:
                    previous = db.execute("SELECT id FROM evidence WHERE legacy_origin=?", (legacy_origin,)).fetchone()
                    if previous:
                        return {"evidence_id": previous["id"], "job_id": None, "sha256": digest.sha256}
                if public_source:
                    previously_imported = db.execute(
                        """SELECT evidence_id FROM public_receipts WHERE case_id=? AND document_id=?""",
                        (case_id, public_source["document_id"]),
                    ).fetchone()
                    if previously_imported:
                        return {"evidence_id": previously_imported["evidence_id"], "job_id": None,
                                "sha256": digest.sha256, "existing": True}
                final = self.blob_path(digest.sha256)
                blob = db.execute("SELECT md5,byte_count FROM blobs WHERE sha256=?", (digest.sha256,)).fetchone()
                if final.exists() or final.is_symlink():
                    if final.is_symlink() or not final.is_file():
                        raise EvidenceError("vault_path_invalid")
                    with self.open_original(digest) as existing:
                        observed = stream_hash(existing, maximum=digest.byte_count)
                    if observed != digest:
                        raise EvidenceError("vault_integrity_mismatch")
                elif blob:
                    raise EvidenceError("vault_original_missing")
                else:
                    final.parent.mkdir(mode=0o700, exist_ok=True)
                    stage.chmod(0o400)
                    os.replace(stage, final)
                    if os.name != "nt":
                        for folder in (final.parent, self.settings.vault):
                            fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
                            try:
                                os.fsync(fd)
                            finally:
                                os.close(fd)
                if blob and (blob["md5"], blob["byte_count"]) != (digest.md5, digest.byte_count):
                    raise EvidenceError("vault_metadata_mismatch")
                db.execute("INSERT OR IGNORE INTO blobs VALUES(?,?,?)", (
                    digest.sha256, digest.md5, digest.byte_count,
                ))
                duplicate = db.execute(
                    "SELECT id FROM evidence WHERE sha256=? AND case_id=? ORDER BY created_at,id LIMIT 1",
                    (digest.sha256, case_id),
                ).fetchone()
                receipt = evidence_id or uid()
                duplicate_id = duplicate["id"] if duplicate else None
                db.execute("INSERT INTO evidence VALUES(?,?,?,?,?,?,?,?)", (
                    receipt, case_id, filename, digest.sha256, actor.id, utcnow(), duplicate_id, legacy_origin,
                ))
                audit(
                    db, actor.id, "evidence.legacy_imported" if legacy_origin else "evidence.received",
                    case_id=case_id, evidence_id=receipt, sha256=digest.sha256, md5=digest.md5,
                    details={"duplicate_in_case": bool(duplicate), "bytes": digest.byte_count},
                )
                job_id = enqueue(db, receipt, actor.id, self.settings.max_attempts)
                if public_source:
                    db.execute("INSERT INTO public_receipts VALUES(?,?,?,?,?)", (
                        receipt, case_id, public_source["document_id"], public_source["snapshot_id"],
                        canonical(public_source),
                    ))
                    audit(db, actor.id, "research.capture_imported", case_id=case_id, evidence_id=receipt,
                          sha256=digest.sha256, md5=digest.md5,
                          details={"public_id": public_source["document_id"],
                                   "snapshot_id": public_source["snapshot_id"],
                                   "content_sha256": public_source["content_sha256"]})
                if batch_id:
                    db.execute("INSERT INTO batch_items VALUES(?,?,?,?,?,NULL)", (
                        batch_id, ordinal, filename, receipt, job_id,
                    ))
            return {
                "evidence_id": receipt, "job_id": job_id, "sha256": digest.sha256,
                "md5": digest.md5, "duplicate_of": duplicate_id, "size_bytes": digest.byte_count,
            }
        finally:
            if stage.exists():
                stage.chmod(0o600)
                stage.unlink()

    def verified_copy(self, evidence: sqlite3.Row, destination: Path, actor_id: str, purpose: str) -> None:
        """Copy and independently rehash the stored original before any use."""
        expected = Digests(evidence["sha256"], evidence["md5"], evidence["byte_count"])
        failed: str | None = None
        try:
            with self.open_original(expected) as source, destination.open("xb") as target:
                observed = stream_hash(source, target, maximum=expected.byte_count)
            if observed != expected:
                failed = "integrity_mismatch"
        except (OSError, EvidenceError) as error:
            failed = str(error) if isinstance(error, EvidenceError) else "vault_read_failed"
        with self.store.connect(write=True) as db:
            audit(
                db, actor_id, "integrity.failed" if failed else "integrity.verified",
                case_id=evidence["case_id"],
                evidence_id=evidence["evidence_id"] if "evidence_id" in evidence.keys() else evidence["id"],
                sha256=expected.sha256, md5=expected.md5,
                details={"purpose": purpose, "failure": failed},
            )
        if failed:
            destination.unlink(missing_ok=True)
            raise EvidenceError(failed)
