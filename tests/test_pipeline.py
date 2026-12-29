"""Acceptance tests across the upload API, worker, database and views."""

from __future__ import annotations

import hashlib
import io
import json
import os
import sqlite3
import time
from dataclasses import replace
from pathlib import Path

import pytest

from xeye.checkpoint import create_checkpoint, keygen, verify_checkpoint
from xeye.legacy import import_phase1
from xeye.models import RetryableError
from xeye.samples import generate
from xeye.store import Store, verify_ledger
from xeye.vault import Vault
from xeye.worker import Worker


def _upload(client, case_id, headers, filename="notes.txt", content=b"user=investigator 192.0.2.9"):
    result = client.post(f"/api/cases/{case_id}/evidence", files={"file": (filename, content)}, headers=headers)
    assert result.status_code == 202, result.text
    return result.json()


def _all(client, route, headers, limit=20):
    items, cursor = [], None
    while True:
        response = client.get(route, headers=headers, params={"limit": limit, **({"cursor": cursor} if cursor else {})})
        assert response.status_code == 200, response.text
        result = response.json()
        items.extend(result["items"])
        cursor = result["next_cursor"]
        if not cursor:
            return items


def test_mixed_folder_ingest_through_timeline(system, tmp_path: Path, ocr_available):
    client, store, case_id, users, auth = system
    paths = generate(tmp_path / "samples")
    if not ocr_available:
        paths = [path for path in paths if path.name not in {"image.jpg", "scan.pdf"}]
    assert len(paths) >= 18
    originals = {path.name: path.read_bytes() for path in paths}
    batch = client.post(f"/api/cases/{case_id}/batches", headers=auth["admin"],
                        files=[("files", (name, data)) for name, data in originals.items()])
    assert batch.status_code == 202, batch.text
    route = "/api/batches/" + batch.json()["batch_id"]
    assert client.get(route, headers=auth["admin"]).json()["progress"] == 0
    worker = Worker(store)
    while worker.process_one():
        pass
    report = client.get(route, headers=auth["admin"]).json()
    files = {item["filename"]: item for item in report["items"]}
    assert report["progress"] == 100, report
    assert {name: item["job_error"] for name, item in files.items() if item["status"] != "succeeded"} == {
        "broken.json": "corrupt_json", "ratio-stand-in.zip": "archive_ratio_limit",
    }
    assert "extension_mismatch:.txt:pdf" in files["renamed.txt"]["warnings"]
    case_evidence = client.get(f"/api/cases/{case_id}/evidence", headers=auth["admin"]).json()["items"]
    by_id = {receipt["id"]: receipt for receipt in case_evidence}
    assert len(by_id) == len(paths)
    for receipt in by_id.values():
        original = originals[receipt["filename"]]
        assert receipt["sha256"] == hashlib.sha256(original).hexdigest()
        assert receipt["md5"] == hashlib.md5(original, usedforsecurity=False).hexdigest()
    observations = _all(client, f"/api/cases/{case_id}/artifacts", auth["admin"])
    timeline = _all(client, f"/api/cases/{case_id}/timeline", auth["admin"], 3)
    assert len({item["id"] for item in observations}) == len(observations)
    assert all(item["sha256"] == by_id[item["source_evidence_id"]]["sha256"] for item in observations)
    assert all(item["md5"] == by_id[item["source_evidence_id"]]["md5"] for item in observations)
    assert all(item["processor_version"] and item["location"] for item in observations)
    methods = {item["extraction_method"].split("/")[0] for item in observations}
    assert {"text-v1", "docx-v1", "pdfium-v1", "csv-v1", "autopsy-tsk-listing-v1", "json-v1", "eml-v1",
            "syslog-v1", "apache-nginx-access-v1", "browser-sqlite-v1", "chat-json-v1", "chat-text-v1",
            "telegram-text-v1"} <= methods
    assert all(item["timestamp"] for item in timeline)
    assert [(item["timestamp"], item["id"]) for item in timeline] == sorted(
        (item["timestamp"], item["id"]) for item in timeline)
    assert any(item["original_timezone"] == "+0500" for item in timeline)
    assert any(len(item["location"]["container"]) == 2 for item in observations)
    if ocr_available:
        ocr = [item for item in observations if item["type"] == "ocr_text"]
        assert {item["filename"] for item in ocr} == {"image.jpg", "scan.pdf"}
        assert all(0 < item["confidence"] <= 1 and item["classification"] == "OCR_TRANSCRIPTION" for item in ocr)
        assert any(item["type"] == "exif" for item in observations)
    assert "Timeline" in client.get("/").text
    assert "fetch(" in client.get("/static/app.js").text


def test_vault_reverify_duplicates_and_cache(system):
    client, store, case_id, users, auth = system
    first = _upload(client, case_id, auth["admin"])
    second = _upload(client, case_id, auth["admin"])
    assert first["evidence_id"] != second["evidence_id"]
    assert second["duplicate_of"] == first["evidence_id"]
    vault = Vault(store)
    original = vault.blob_path(first["sha256"])
    assert original.stat().st_mode & 0o222 == 0
    worker = Worker(store)
    assert worker.process_one()
    assert worker.process_one()
    findings = _all(client, f"/api/cases/{case_id}/artifacts", auth["admin"])
    assert {item["source_evidence_id"] for item in findings if item["type"] == "ipv4"} == {
        first["evidence_id"], second["evidence_id"],
    }
    with store.connect() as db:
        assert db.execute("SELECT count(*) FROM blobs").fetchone()[0] == 1
        assert db.execute("SELECT count(*) FROM extraction_cache").fetchone()[0] == 1
        assert [json.loads(row[0])["cached"] for row in db.execute(
            "SELECT details FROM audit WHERE action='analysis.completed' ORDER BY seq")] == [False, True]
        verified_ids = {row[0] for row in db.execute("SELECT evidence_id FROM audit WHERE action='integrity.verified'")}
        assert verified_ids == {first["evidence_id"], second["evidence_id"]}
    original.chmod(0o600)
    try:
        data = original.read_bytes()
        original.write_bytes(b"Y" + data[1:])
    finally:
        original.chmod(0o400)
    assert client.get("/api/evidence/" + first["evidence_id"] + "/download", headers=auth["admin"]).status_code == 409
    rerun = client.post("/api/evidence/" + first["evidence_id"] + "/runs", headers=auth["admin"]).json()["job_id"]
    assert worker.process_one()
    failed = client.get("/api/jobs/" + rerun, headers=auth["admin"]).json()
    assert failed["status"] == "failed" and failed["error_code"] == "integrity_mismatch"
    visible = _all(client, f"/api/cases/{case_id}/artifacts", auth["admin"])
    assert first["evidence_id"] not in {item["source_evidence_id"] for item in visible}


def test_vault_write_directory_keeps_legacy_originals_available(system):
    client, store, case_id, users, auth = system
    contents = b"legacy evidence"
    legacy = _upload(client, case_id, auth["admin"], "legacy.txt", contents)
    old_path = Vault(store).blob_path(legacy["sha256"])
    write_dir = store.settings.root / "vault-active"
    new_store = Store(replace(store.settings, vault_write_dir=str(write_dir)))
    new_store.initialize()
    new_vault = Vault(new_store)
    duplicate = new_vault.ingest(io.BytesIO(contents), "copy.txt", case_id, users["admin"])
    receipt = new_vault.ingest(io.BytesIO(b"new evidence"), "new.txt", case_id, users["admin"])
    assert duplicate["sha256"] == legacy["sha256"]
    assert new_vault.blob_path(legacy["sha256"]) == old_path
    assert new_vault.blob_path(receipt["sha256"]).is_relative_to(write_dir)
    assert not (write_dir / legacy["sha256"][:2] / legacy["sha256"]).exists()
    assert old_path.is_file()
    assert old_path.stat().st_mode & 0o222 == 0


def test_role_visibility_pii_and_archive(system):
    client, store, case_id, users, auth = system
    uploaded = _upload(client, case_id, auth["admin"], content=b"analyst@example.org")
    assert client.get("/api/jobs/" + uploaded["job_id"], headers=auth["outside"]).status_code == 404
    assert client.get("/api/cases", headers=auth["reviewer"]).json()["items"] == []
    assert client.put(f"/api/cases/{case_id}/members", headers=auth["admin"],
                      json={"username": "reviewer", "role": "reviewer"}).status_code == 200
    assert Worker(store).process_one()
    assert client.get(f"/api/cases/{case_id}/custody", headers=auth["reviewer"]).status_code == 404
    assert client.get("/api/evidence/" + uploaded["evidence_id"] + "/download", headers=auth["reviewer"]).status_code == 404
    receipt = client.get("/api/evidence/" + uploaded["evidence_id"] + "/download", headers=auth["admin"])
    assert receipt.content == b"analyst@example.org"
    findings = _all(client, f"/api/cases/{case_id}/artifacts", auth["reviewer"])
    assert findings and all(item["value"] == "[restricted]" for item in findings)
    assert client.delete(f"/api/cases/{case_id}", headers=auth["admin"]).status_code == 204
    assert Vault(store).blob_path(uploaded["sha256"]).is_file()
    assert client.post(f"/api/cases/{case_id}/evidence", headers=auth["admin"],
                       files={"file": ("new.txt", b"new")}).status_code == 409


def test_leases_recover_and_transient_failures_back_off(system, monkeypatch):
    client, store, case_id, users, auth = system
    job_id = _upload(client, case_id, auth["admin"])["job_id"]
    worker = Worker(store)
    claimed = worker._claim()
    assert claimed["id"] == job_id
    with store.connect(write=True) as db:
        db.execute("UPDATE jobs SET lease_until=? WHERE id=?", (time.time() - 1, job_id))
    assert worker._claim() is None
    fault = client.get("/api/jobs/" + job_id, headers=auth["admin"]).json()
    assert fault["status"] == "retry" and fault["error_code"] == "worker_lease_expired"
    time.sleep(0.03)
    original_run = worker._run_parser

    def temporary_failure(*args):
        raise RetryableError("simulated_local_unavailable")

    monkeypatch.setattr(worker, "_run_parser", temporary_failure)
    assert worker.process_one()
    assert client.get("/api/jobs/" + job_id, headers=auth["admin"]).json()["attempt"] == 2
    monkeypatch.setattr(worker, "_run_parser", original_run)
    time.sleep(0.06)
    assert worker.process_one()
    result = client.get("/api/jobs/" + job_id, headers=auth["admin"]).json()
    assert result["status"] == "succeeded" and result["attempt"] == 3


def test_file_rejections_and_audit_checkpoint(system, tmp_path: Path):
    client, store, case_id, users, auth = system
    result = client.post(f"/api/cases/{case_id}/batches", headers=auth["admin"],
                         files=[("files", ("empty.txt", b"")), ("files", ("valid.txt", b"192.0.2.7"))])
    assert result.status_code == 202
    assert result.json()["items"][0]["error_code"] == "empty_file"
    private, public, checkpoint = (tmp_path / item for item in ("priv", "pub", "head.json"))
    keygen(private, public)
    head = create_checkpoint(store, private, checkpoint)
    assert Worker(store).process_one()
    assert verify_checkpoint(store, public, checkpoint)[0] > head["sequence"]
    with store.connect() as db:
        assert verify_ledger(db)[0] > 0
    for sql in ("UPDATE audit SET action='edited'", "DELETE FROM audit"):
        with pytest.raises(sqlite3.IntegrityError, match="append-only"), store.connect(write=True) as db:
            db.execute(sql)


def test_migrate_legacy_original_read_only_and_resume(system, tmp_path: Path):
    client, store, case_id, users, auth = system
    legacy = tmp_path / "legacy"
    files = legacy / "evidence"
    files.mkdir(parents=True)
    data = b"Phase 1 example 192.0.2.10"
    stored = files / "ev-111111111111.log"
    stored.write_bytes(data)
    db = sqlite3.connect(legacy / "xeye.sqlite3")
    with db:
        db.executescript("""CREATE TABLE cases(id,title,description,kind,source_name,source_url,source_status,created_at,updated_at,is_demo);
                            CREATE TABLE evidence(id,case_id,filename,sha256,stored_name);
                            INSERT INTO cases VALUES('case-111111111111','Legacy synthetic','notes','evidence','','','local','old','old',0);""")
        db.executemany("INSERT INTO evidence VALUES(?,'case-111111111111','legacy.log',?,?)", [
            ("ev-111111111111", hashlib.sha256(data).hexdigest(), stored.name),
            ("ev-222222222222", "0" * 64, "ev-222222222222.log"),
        ])
    db.close()
    (files / "ev-222222222222.log").write_bytes(b"mismatch")
    before = (legacy / "xeye.sqlite3").read_bytes()
    result = import_phase1(store, legacy, users["admin"])
    assert result == {"cases_added": 1, "files_added": 1, "files_already_imported": 0,
                      "errors": [{"evidence_id": "ev-222222222222", "code": "legacy_hash_mismatch"}]}
    assert import_phase1(store, legacy, users["admin"])["files_already_imported"] == 1
    assert (legacy / "xeye.sqlite3").read_bytes() == before and stored.read_bytes() == data
    assert Worker(store).process_one()
    case = client.get("/api/cases/case-111111111111/evidence", headers=auth["admin"]).json()
    assert case["items"][0]["id"] == "ev-111111111111"


@pytest.mark.parametrize("format,variable", [("evtx", "XEYE_TEST_EVTX"), ("msg", "XEYE_TEST_MSG")])
def test_public_format_fixture(system, format, variable):
    path = os.getenv(variable)
    if not path:
        pytest.skip("Set " + variable + " to a compatible local test fixture.")
    client, store, case_id, users, auth = system
    evidence = _upload(client, case_id, auth["admin"], "fixture." + format, Path(path).read_bytes())
    assert Worker(store).process_one()
    result = client.get("/api/jobs/" + evidence["job_id"], headers=auth["admin"]).json()
    assert result["status"] == "succeeded", result
    if format == "evtx":
        events = client.get(f"/api/cases/{case_id}/windows-events.json", headers=auth["admin"], params={"limit": 1})
        assert events.status_code == 200 and events.json()["items"][0]["event"]["system"]
        csv = client.get(f"/api/cases/{case_id}/windows-events.csv", headers=auth["admin"], params={"limit": 1})
        assert csv.status_code == 200 and "source_evidence_id" in csv.text
    else:
        assert any(item["type"] in {"mail_header", "mail_body"}
                   for item in _all(client, f"/api/cases/{case_id}/artifacts", auth["admin"]))
