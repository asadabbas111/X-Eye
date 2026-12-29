"""Read uploaded Autopsy manifests and checkpointed Sleuth Kit case databases."""

from __future__ import annotations

import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from defusedxml import ElementTree
from defusedxml.common import DefusedXmlException

from ..models import Artifact, EvidenceError, InputFile
from .base import BaseParser, Context, LimitExceeded
from .system import evidence_database, ordinary_tables

MANIFEST_LIMIT = 2 * 1024 * 1024
FILE_COLUMNS = (
    "obj_id", "name", "parent_path", "data_source_obj_id", "fs_obj_id",
    "meta_addr", "size", "type", "meta_type", "meta_flags", "mime_type",
    "md5", "sha1", "sha256", "crtime", "mtime", "atime", "ctime",
)
FILE_TIMES = ("crtime", "mtime", "atime", "ctime")
ATTRIBUTE_VALUES = ("value_text", "value_int32", "value_int64", "value_double")
ATTRIBUTE_COLUMNS = ("artifact_id", "artifact_type_id", "attribute_type_id", "value_type", "source", *ATTRIBUTE_VALUES)


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


class AutopsyManifestParser(BaseParser):
    """Treat case metadata and paths as observations, with no path resolution."""

    method = "autopsy-manifest-v1"
    priority = 82

    def can_parse(self, source: InputFile) -> bool:
        return Path(source.name).suffix.lower() == ".aut"

    def parse(self, source: InputFile, context: Context) -> list[Artifact]:
        with source.path.open("rb") as stream:
            data = stream.read(MANIFEST_LIMIT + 1)
        if len(data) > MANIFEST_LIMIT:
            raise LimitExceeded("autopsy_manifest_size_limit")
        try:
            root = ElementTree.fromstring(data, forbid_dtd=True)
        except (ElementTree.ParseError, DefusedXmlException, ValueError) as error:
            raise EvidenceError("invalid_autopsy_manifest") from error
        if _local_name(root.tag) != "AutopsyCase":
            raise EvidenceError("unsupported_autopsy_manifest")

        output: list[Artifact] = []
        pending = [(root, "/AutopsyCase", 0)]
        try:
            while pending:
                node, path, depth = pending.pop()
                if depth >= 32:
                    context.warn("autopsy_manifest_depth_limit")
                    continue
                if node.text and node.text.strip():
                    context.observe(output, node.text.strip(), source.location(xml_path=path),
                                    self.method, kind="autopsy_case_field", pii=True)
                for name, value in node.attrib.items():
                    context.observe(output, value, source.location(xml_path=f"{path}/@{_local_name(name)}"),
                                    self.method, kind="autopsy_case_field", pii=True)
                for index, child in reversed(list(enumerate(node, 1))):
                    pending.append((child, f"{path}/{_local_name(child.tag)}[{index}]", depth + 1))
        except LimitExceeded as error:
            context.warn(str(error))
        return output


def _table_rows(db: sqlite3.Connection, table: str, columns: tuple[str, ...], limit: int):
    """Select only caller-provided identifiers and bound stored text before decoding."""
    present = {row[1] for row in db.execute(f'PRAGMA table_info("{table}")')}
    selected = []
    for column in columns:
        if column not in present:
            selected.append(f'NULL AS "{column}"')
            continue
        reference = f'"{column}"'
        selected.append(
            f"CASE WHEN typeof({reference}) IN ('text', 'blob') "
            f"THEN substr(CAST({reference} AS TEXT), 1, 4096) ELSE {reference} END AS {reference}"
        )
    return db.execute(f'SELECT {", ".join(selected)} FROM "{table}" LIMIT ?', (limit,))


def _utc_epoch(value: object) -> datetime | None:
    if type(value) not in {int, float} or value <= 0:
        return None
    try:
        return datetime.fromtimestamp(value, tz=timezone.utc)
    except (OverflowError, ValueError, OSError):
        return None


class AutopsyDatabaseParser(BaseParser):
    """Expose file records, stored hashes, times and textual blackboard attributes."""

    method = "autopsy-sqlite-v1"
    priority = 85

    def can_parse(self, source: InputFile) -> bool:
        if source.mime != "sqlite":
            return False
        try:
            with evidence_database(source.path) as db:
                return {"tsk_files", "tsk_objects"} <= ordinary_tables(db)
        except sqlite3.Error:
            return False

    def parse(self, source: InputFile, context: Context) -> list[Artifact]:
        output: list[Artifact] = []
        try:
            with evidence_database(source.path) as db:
                db.row_factory = sqlite3.Row
                db.text_factory = lambda value: value.decode("utf-8", "replace")
                tables = ordinary_tables(db)
                has_attributes = "blackboard_attributes" in tables and db.execute(
                    "SELECT 1 FROM blackboard_attributes LIMIT 1"
                ).fetchone() is not None
                remaining = max(0, context.settings.max_records - context.records)
                file_limit = remaining // 2 if has_attributes and remaining > 1 else remaining
                self._files(db, source, context, output, file_limit)
                if has_attributes:
                    self._attributes(db, tables, source, context, output,
                                     context.settings.max_records - context.records)
        except LimitExceeded as error:
            context.warn(str(error))
        except sqlite3.Error as error:
            if not output:
                raise EvidenceError("corrupt_or_incompatible_autopsy_sqlite") from error
            context.warn("autopsy_sqlite_partial_read")
        return output

    def _files(self, db, source, context, output, limit):
        for index, row in enumerate(_table_rows(db, "tsk_files", FILE_COLUMNS, limit + 1), 1):
            if index > limit:
                context.warn("autopsy_file_record_limit")
                break
            name = row["name"] or ""
            parent = row["parent_path"] or ""
            path = f"{str(parent).rstrip('/')}/{name}" if parent else str(name)
            location = source.location(
                table="tsk_files", record_id=row["obj_id"], row=index,
                original_path=path[:4096], data_source_obj_id=row["data_source_obj_id"],
                filesystem_obj_id=row["fs_obj_id"], inode=row["meta_addr"], byte_count=row["size"],
                file_type=row["type"], meta_type=row["meta_type"], meta_flags=row["meta_flags"],
                mime_type=row["mime_type"],
            )
            context.observe(output, path or f"Autopsy object {row['obj_id']}", location, self.method,
                            kind="autopsy_file", pii=True)
            for algorithm, length in (("md5", 32), ("sha1", 40), ("sha256", 64)):
                value = row[algorithm]
                if isinstance(value, str) and len(value) == length and re.fullmatch(r"[0-9a-fA-F]+", value):
                    context.add(output, Artifact(algorithm, value, value.lower(), {**location, "field": algorithm},
                                                 self.method, 1.0))
            for field in FILE_TIMES:
                moment = _utc_epoch(row[field])
                if moment:
                    stamp = moment.isoformat().replace("+00:00", "Z")
                    context.add(output, Artifact("timestamp", stamp, stamp, {**location, "field": field},
                                                 self.method, 1.0, stamp, "UTC"))

    def _attributes(self, db, tables, source, context, output, limit):
        descriptions = {}
        if "blackboard_attribute_types" in tables:
            descriptions = {
                row[0]: row[1] for row in _table_rows(db, "blackboard_attribute_types",
                                                    ("attribute_type_id", "type_name"), 4096)
            }
        for index, row in enumerate(_table_rows(db, "blackboard_attributes", ATTRIBUTE_COLUMNS, limit + 1), 1):
            if index > limit:
                context.warn("autopsy_attribute_record_limit")
                break
            value = next((row[field] for field in ATTRIBUTE_VALUES if row[field] is not None), None)
            if value is None:
                continue
            artifact_id = row["artifact_id"]
            location = source.location(
                table="blackboard_attributes", row=index,
                artifact_id=str(artifact_id) if isinstance(artifact_id, int) else artifact_id,
                artifact_type_id=row["artifact_type_id"], attribute_type_id=row["attribute_type_id"],
                attribute_type=descriptions.get(row["attribute_type_id"]), module=row["source"],
            )
            moment = _utc_epoch(row["value_int64"]) if row["value_type"] == 5 else None
            context.observe(output, str(value), location, self.method, kind="autopsy_attribute",
                            timestamp=moment, pii=True)
