"""Synthetic Autopsy uploads exercise the normal case and vault workflow."""

from __future__ import annotations

import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from xeye.config import Settings
from xeye.models import EvidenceError
from xeye.parsers import extract_file
from xeye.parsers.base import Context
from xeye.worker import Worker


def _case_database(path: Path) -> None:
    with closing(sqlite3.connect(path)) as db, db:
        db.executescript("""
            CREATE TABLE tsk_objects(obj_id INTEGER PRIMARY KEY, par_obj_id INTEGER, type INTEGER);
            CREATE TABLE tsk_files(
                obj_id INTEGER PRIMARY KEY, name TEXT, parent_path TEXT, data_source_obj_id INTEGER,
                meta_addr INTEGER, size INTEGER, md5 TEXT, sha256 TEXT, mtime INTEGER
            );
            CREATE TABLE blackboard_attributes(
                artifact_id INTEGER, artifact_type_id INTEGER, attribute_type_id INTEGER,
                source TEXT, value_type INTEGER, value_text TEXT, value_int64 INTEGER
            );
            CREATE TABLE blackboard_attribute_types(attribute_type_id INTEGER PRIMARY KEY, type_name TEXT);
            INSERT INTO tsk_objects VALUES(42, 5, 4);
            INSERT INTO blackboard_attribute_types VALUES(1, 'TSK_URL'), (2, 'TSK_DATETIME');
            INSERT INTO blackboard_attributes VALUES
                (-9223372036854775808, 2, 1, 'Synthetic browser', 0, 'https://example.org/autopsy-fixture', NULL),
                (-9223372036854775808, 2, 2, 'Synthetic browser', 5, NULL, 1700000000);
        """)
        db.execute("INSERT INTO tsk_files VALUES(?,?,?,?,?,?,?,?,?)",
                   (42, "notes.txt", "/fixtures/", 5, 763, 18, "a" * 32, "b" * 64, 1700000000))


def test_autopsy_manifest_and_database_use_normal_evidence_entrypoint(system, tmp_path: Path):
    client, store, case, _, roles = system
    headers = roles["admin"]
    manifest = tmp_path / "synthetic.aut"
    manifest.write_text(
        """<AutopsyCase><SchemaVersion>3.0</SchemaVersion><Case><Name>Synthetic case</Name>
        <DatabaseName>missing/reference.db</DatabaseName></Case></AutopsyCase>""",
        encoding="utf-8",
    )
    database = tmp_path / "autopsy.db"
    _case_database(database)
    originals = {path: path.read_bytes() for path in (manifest, database)}
    response = client.post(
        f"/api/cases/{case}/batches", headers=headers,
        files=[("files", (path.name, contents)) for path, contents in originals.items()],
    )
    assert response.status_code == 202, response.text
    worker = Worker(store)
    assert worker.process_one()
    assert worker.process_one()
    assert not worker.process_one()
    findings = client.get(f"/api/cases/{case}/artifacts", headers=headers).json()["items"]

    assert any(item["type"] == "autopsy_case_field" and item["value"] == "Synthetic case" for item in findings)
    assert any(item["type"] == "autopsy_case_field" and item["value"] == "missing/reference.db" for item in findings)
    catalog = next(item for item in findings if item["type"] == "autopsy_file")
    assert catalog["location"]["original_path"] == "/fixtures/notes.txt"
    assert catalog["location"]["record_id"] == 42
    assert catalog["location"]["inode"] == 763
    assert any(item["type"] == "sha256" and item["value"] == "b" * 64 for item in findings)
    assert any(item["type"] == "url" and item["location"]["artifact_id"] == "-9223372036854775808"
               for item in findings)
    assert any(item["type"] == "timestamp" and item["location"].get("field") == "mtime" for item in findings)
    assert any(item["type"] == "timestamp" and item["location"].get("attribute_type") == "TSK_DATETIME"
               for item in findings)
    assert all(path.read_bytes() == original for path, original in originals.items())
    assert not any(tmp_path.glob("autopsy.db-*"))
    assert not (tmp_path / "missing").exists()

    granted = client.put(f"/api/cases/{case}/members", headers=headers,
                         json={"username": "reviewer", "role": "reviewer"})
    assert granted.status_code == 200
    shared = client.get(f"/api/cases/{case}/artifacts", headers=roles["reviewer"])
    assert shared.status_code == 200
    assert "/fixtures/notes.txt" not in shared.text


def test_autopsy_manifest_rejects_doctype(tmp_path: Path):
    manifest = tmp_path / "synthetic.aut"
    manifest.write_text("<!DOCTYPE AutopsyCase><AutopsyCase/>", encoding="ascii")
    with pytest.raises(EvidenceError, match="invalid_autopsy_manifest"):
        extract_file(manifest, manifest.name, Context(Settings(tmp_path), tmp_path))
