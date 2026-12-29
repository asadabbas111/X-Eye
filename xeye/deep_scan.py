"""Local file inventory and triage for extracted evidence."""

from __future__ import annotations

import hashlib
import math
import sqlite3
import warnings
from collections import Counter
from contextlib import closing
from pathlib import Path

from .models import Artifact, InputFile
from .parsers.base import Context

IMAGE_TYPES = {"png", "jpeg", "gif", "tiff", "bmp", "webp"}
DEFAULT_RULES = Path(__file__).with_name("default-triage.yar")


class DeepScanner:
    def __init__(self, context: Context) -> None:
        self.rules = None
        self.hashes = None
        try:
            import yara
        except ImportError:
            context.warn("yara_dependency_unavailable")
        else:
            sources = {"default": str(DEFAULT_RULES)}
            if context.settings.yara_rules:
                sources["local"] = context.settings.yara_rules
            try:
                self.rules = yara.compile(filepaths=sources, includes=False)
            except yara.Error:
                context.warn("yara_rules_invalid")
                self.rules = yara.compile(filepath=str(DEFAULT_RULES))
        if context.settings.known_hashes:
            try:
                uri = Path(context.settings.known_hashes).resolve().as_uri()
                with closing(self._connect(uri)) as database:
                    database.execute("SELECT digest, verdict FROM hashes LIMIT 0")
                self.hashes = uri
            except sqlite3.Error:
                context.warn("known_hash_database_unavailable")

    @staticmethod
    def _connect(uri: str) -> sqlite3.Connection:
        return sqlite3.connect(uri + "?mode=ro&immutable=1", uri=True)

    def scan(self, source: InputFile, context: Context, output: list[Artifact], mismatch: str | None) -> None:
        chain = [entry["path"] for entry in source.members]
        location = source.location(path=" -> ".join([context.root_name or source.name, *chain]),
                                   archive_depth=sum(entry.get("archive_member", True) for entry in source.members))

        def emit(kind: str, value: str, method: str, *, pii: bool = False, **details: object) -> None:
            context.add(output, Artifact(kind, value, value, {**location, **details}, method, 1.0, pii=pii))

        hashes = {
            "md5": hashlib.md5(usedforsecurity=False),
            "sha1": hashlib.sha1(usedforsecurity=False),
            "sha256": hashlib.sha256(),
        }
        counts: Counter[int] = Counter()
        with source.path.open("rb") as stream:
            while chunk := stream.read(1024 * 1024):
                counts.update(chunk)
                for digest in hashes.values():
                    digest.update(chunk)
        digests = {name: digest.hexdigest() for name, digest in hashes.items()}
        size = sum(counts.values())
        hits = []
        if self.hashes:
            try:
                with closing(self._connect(self.hashes)) as database:
                    hits = database.execute(
                        "SELECT digest, verdict FROM hashes WHERE digest IN (?,?,?) ORDER BY verdict, digest",
                        tuple(digests.values()),
                    ).fetchall()
                if any(verdict == "bad" for _, verdict in hits):
                    hits = [(digest, verdict) for digest, verdict in hits if verdict == "bad"]
            except sqlite3.Error:
                context.warn("known_hash_lookup_failed")
        if hits and source.members:
            source.members[-1]["hash_verdict"] = hits[0][1]
        emit("file_inventory", digests["sha256"], "deep-scan/hashes-v1",
             hashes=digests, byte_count=size, detected_type=source.mime)
        for digest, verdict in hits:
            emit("known_" + verdict, digest, "deep-scan/hash-set-v1",
                 priority="high" if verdict == "bad" else "low")
        if mismatch:
            emit("extension_mismatch", mismatch, "deep-scan/signature-v1")
        if size:
            entropy = -sum((count / size) * math.log2(count / size) for count in counts.values())
            if entropy >= 7.5:
                emit("high_entropy", "Likely encrypted, compressed, or packed", "deep-scan/shannon-v1",
                     bits_per_byte=round(entropy, 4))
        if self.rules:
            import yara
            try:
                matches = self.rules.match(str(source.path), timeout=5)
            except yara.Error:
                context.warn("yara_scan_failed:" + str(location["path"]))
            else:
                for match in matches:
                    sensitive = bool(match.meta.get("sensitive")) or match.namespace != "default"
                    instances = ((string.identifier, instance) for string in match.strings
                                 for instance in string.instances)
                    matched = False
                    for identifier, instance in instances:
                        matched = True
                        value = "[redacted]" if sensitive else instance.matched_data[:256].decode("utf-8", "replace")
                        emit("yara_match", value, "deep-scan/yara-v1", pii=sensitive, rule=match.rule,
                             yara_namespace=match.namespace, string_id=identifier, byte_offset=instance.offset)
                    if not matched:
                        emit("yara_match", match.rule, "deep-scan/yara-v1", rule=match.rule,
                             yara_namespace=match.namespace)
        if source.mime in IMAGE_TYPES:
            from PIL import Image
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("error", Image.DecompressionBombWarning)
                    with Image.open(source.path) as image:
                        pixels = image.width * image.height
                        bytes_per_band = 4 if image.mode in {"I", "F"} else 2 if image.mode.startswith("I;16") else 1
                        if size > pixels * len(image.getbands()) * bytes_per_band * 2 + 65_536:
                            emit("possible_steganography", "Possible steganography, recommend manual review",
                                 "deep-scan/image-size-v1", width=image.width, height=image.height)
            except (OSError, ValueError, Image.DecompressionBombError, Image.DecompressionBombWarning):
                context.warn("image_heuristic_unavailable")
