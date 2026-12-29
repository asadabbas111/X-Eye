"""File signature detection independent of an upload's claimed extension."""

from __future__ import annotations

from pathlib import Path

import magic

SIGNATURES = {
    ".pdf": {"pdf"}, ".docx": {"zip"}, ".eml": {"mail", "text"}, ".msg": {"ole"},
    ".evtx": {"evtx"}, ".sqlite": {"sqlite"}, ".sqlite3": {"sqlite"}, ".db": {"sqlite"},
    ".zip": {"zip"}, ".tar": {"tar"}, ".tgz": {"gzip"}, ".gz": {"gzip"},
    ".7z": {"7z"}, ".rar": {"rar"}, ".bz2": {"bzip2"}, ".xz": {"xz"},
    ".e01": {"ewf"}, ".ex01": {"ewf"},
    ".png": {"png"}, ".jpg": {"jpeg"}, ".jpeg": {"jpeg"}, ".tif": {"tiff"}, ".tiff": {"tiff"},
    ".gif": {"gif"}, ".bmp": {"bmp"}, ".webp": {"webp"},
    ".txt": {"text", "mail"}, ".csv": {"text"}, ".json": {"text"}, ".md": {"text"}, ".log": {"text"},
    ".syslog": {"text"}, ".tsv": {"text"},
}
MIMES = {"application/pdf": "pdf", "application/zip": "zip", "application/x-tar": "tar",
         "application/gzip": "gzip", "application/x-gzip": "gzip", "message/rfc822": "mail",
         "application/json": "text", "application/x-empty": "text",
         "image/png": "png", "image/jpeg": "jpeg", "image/tiff": "tiff", "image/gif": "gif",
         "image/bmp": "bmp", "image/x-ms-bmp": "bmp", "image/webp": "webp"}
MAGIC_PREFIX = (
    (b"MDMP", "windows-minidump"),
    (b"EVF\x09\x0d\x0a\xff\x00", "ewf"), (b"EVF2\x0d\x0a\x81\x00", "ewf"),
    (b"7z\xbc\xaf\x27\x1c", "7z"), (b"Rar!\x1a\x07", "rar"),
    (b"BZh", "bzip2"), (b"\xfd7zXZ\x00", "xz"),
    (b"SQLite format 3\x00", "sqlite"), (b"ElfFile\x00", "evtx"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole"), (b"\x1f\x8b", "gzip"),
    (b"PK\x03\x04", "zip"), (b"PK\x05\x06", "zip"),
    (b"\x89PNG\r\n\x1a\n", "png"), (b"\xff\xd8\xff", "jpeg"),
)


def detect(path: Path, name: str) -> tuple[str, str | None]:
    """Return detected family and a mismatch flag for recognized suffixes."""
    with path.open("rb") as stream:
        head = stream.read(8192)
    mime = magic.from_buffer(head, mime=True)
    kind = next((tag for prefix, tag in MAGIC_PREFIX if head.startswith(prefix)), None)
    if kind is None:
        kind = "tar" if head[257:262] == b"ustar" else MIMES.get(mime)
    if kind is None:
        kind = "text" if mime.startswith("text/") or head.startswith((b"\xff\xfe", b"\xfe\xff")) else mime
    suffix = Path(name).suffix.lower()
    allowed = SIGNATURES.get(suffix)
    warning = f"extension_mismatch:{suffix}:{kind}" if allowed and kind not in allowed else None
    return kind, warning
