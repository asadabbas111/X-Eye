"""Windows minidumps flow through Vault, the worker, local search, and reports."""

import hashlib
import io
import struct
import zipfile

from xeye.worker import Worker
from xeye_ai.service import AnalysisWorker


def _sample():
    misc = struct.pack("<III", 12, 1, 1234)
    thread = struct.pack("<IIIII", 1, 42, 0, 8, 9) + bytes(32)
    region = struct.pack("<IIQ", 16, 48, 1) + struct.pack(
        "<QQI4xQIII4x", 0xA000, 0xA000, 0x40, 0x1000, 0x1000, 0x40, 0x20000,
    )
    streams = [(15, misc), (3, thread), (16, region), (6, bytes(16))]
    directory = bytearray()
    body = bytearray()
    for stream_type, content in streams:
        directory.extend(struct.pack("<III", stream_type, len(content), 32 + 12 * len(streams) + len(body)))
        body.extend(content)
    return struct.pack("<4sIIIIIQ", b"MDMP", 0xA793, len(streams), 32, 0, 0, 0) + directory + body


def test_minidump_pipeline(system):
    client, store, case_id, _, roles = system
    auth = roles["admin"]
    data = _sample()
    response = client.post(f"/api/cases/{case_id}/batches", headers=auth,
                           files={"files": ("capture.dmp", data)})
    assert response.is_success, response.text
    assert Worker(store).process_one()
    evidence, = client.get(f"/api/cases/{case_id}/evidence", headers=auth).json()["items"]
    assert evidence["status"] == "succeeded"
    assert evidence["sha256"] == hashlib.sha256(data).hexdigest()
    assert "memory_dump_invalid_stream_size:6" in evidence["warnings"]
    artifacts = client.get(f"/api/cases/{case_id}/artifacts", headers=auth).json()["items"]
    findings = {row["type"]: row for row in artifacts}
    assert "PID 1234" in findings["memory_process"]["value"]
    assert findings["memory_thread"]["location"]["thread_id"] == 42
    assert findings["memory_region"]["location"]["virtual_address"] == "0xA000"

    response = client.post(f"/api/cases/{case_id}/ai", headers=auth,
                           json={"mode": "qa", "question": 'Find memory findings "PID 1234"'})
    assert response.is_success, response.text
    assert AnalysisWorker(store).process_one()
    result = client.get(f"/api/ai/runs/{response.json()['run_id']}", headers=auth).json()["result"]
    hit, = result["evidence_highlights"]
    assert hit["artifact_id"] == findings["memory_process"]["id"]
    assert hit["location"]["byte_offset"] == 80

    report = client.get(f"/api/workspace/cases/{case_id}/report/docx", headers=auth)
    assert report.is_success, report.text
    with zipfile.ZipFile(io.BytesIO(report.content)) as document:
        xml = document.read("word/document.xml")
    assert b"Memory dump findings" in xml and b"file byte offset 80" in xml
    assert b"Memory dump coverage warnings" in xml and b"PID 1234" in xml


def test_other_dmp_formats_are_explicitly_rejected(system):
    client, store, case_id, _, roles = system
    auth = roles["admin"]
    response = client.post(f"/api/cases/{case_id}/batches", headers=auth,
                           files={"files": ("kernel.dmp", b"PAGEDU64" + bytes(60))})
    assert response.is_success, response.text
    assert Worker(store).process_one()
    evidence, = client.get(f"/api/cases/{case_id}/evidence", headers=auth).json()["items"]
    assert evidence["status"] == "failed"
    assert evidence["error_code"] == "memory_dump_unsupported:expected_windows_user_mode_minidump"
