"""Synthetic evidence exercises deep scanning, archive limits and disk recovery."""

from __future__ import annotations

import bz2
import gzip
import hashlib
import io
import json
import lzma
import os
import re
import shutil
import struct
import subprocess
import zipfile
from pathlib import Path

import pytest

from xeye.config import Settings
from xeye.hash_sets import build
from xeye.models import Artifact
from xeye import parse_process
from xeye.parsers import extract_file
from xeye.parsers.base import Context, LimitExceeded
from xeye.parsers.disk_images import DiskImageParser
from xeye.worker import Worker
from xeye.wsl_disk_job import _SparseDiskCopy

PASSWORD = b"fixture-known-password"


def test_large_parser_output_preserves_complete_findings(tmp_path, monkeypatch):
    monkeypatch.setattr(parse_process, "MAX_RESULT_BYTES", 500)
    output = tmp_path / "result"
    first = Artifact("text", "first", "first", {"line": 1}, "test", 1.0)
    large = Artifact("text", "x" * 500, "x" * 500, {"line": 2}, "test", 1.0)
    parse_process._write_findings(output, [first, large], "disk-image-v1", ["existing warning"])
    result = json.loads(output.read_bytes())
    assert output.stat().st_size <= 500
    assert [item["value"] for item in result["artifacts"]] == ["first"]
    assert result["warnings"] == ["existing warning", "result_size_limit: additional findings omitted"]


def _optional(name: str):
    return pytest.importorskip(name, exc_type=ImportError)


def _zip(entries: dict[str, bytes]) -> bytes:
    target = io.BytesIO()
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as package:
        for name, data in entries.items():
            package.writestr(name, data)
    return target.getvalue()


@pytest.mark.parametrize(("limits", "warning"), [
    ({"max_disk_file_records": 2}, "disk_file_record_limit"),
    ({"max_disk_file_artifacts": 3}, "disk_file_artifact_limit"),
])
def test_disk_file_budget_keeps_partial_text_and_scans_later_files(tmp_path: Path, limits, warning):
    context = Context(Settings(tmp_path, **limits), tmp_path, root_name="evidence.dd")
    artifacts = []
    for path, data in (
        ("/large.txt", b"first record\nsecond record\ntruncated record\n"),
        ("/later.txt", b"later evidence\n"),
    ):
        DiskImageParser._materialize(lambda offset, size: data[offset:offset + size], len(data),
                                     {"path": path, "archive_member": False}, context, artifacts)
    assert [item.value for item in artifacts if item.type == "text"] == [
        "first record", "second record", "later evidence",
    ]
    assert warning in context.warnings
    assert "limit_at:evidence.dd -> /large.txt" in context.warnings


def test_disk_cutoff_preserves_files_indexed_before_the_deadline(tmp_path: Path):
    context = Context(Settings(tmp_path), tmp_path, root_name="evidence.dd")
    artifacts = []
    content = b"already indexed\n"
    DiskImageParser._materialize(lambda offset, size: content[offset:offset + size], len(content),
                                 {"path": "/first.txt", "archive_member": False}, context, artifacts)
    context.disk_deadline = 0
    with pytest.raises(LimitExceeded, match="disk_scan_time_limit"):
        DiskImageParser._materialize(lambda offset, size: pytest.fail("read after cutoff"), len(content),
                                     {"path": "/late.txt", "archive_member": False}, context, artifacts)
    assert [item.value for item in artifacts if item.type == "text"] == ["already indexed"]


def test_sparse_disk_staging_preserves_data_and_trailing_zeroes(tmp_path: Path):
    path = tmp_path / "staged.dd"
    chunks = (bytes(8192), b"partition data", bytes(16_384))
    with path.open("xb") as handle:
        copy = _SparseDiskCopy(handle)
        for chunk in chunks:
            assert copy.write(chunk) == len(chunk)
        handle.truncate()
    assert path.read_bytes() == b"".join(chunks)


def _nested() -> bytes:
    pyzipper = _optional("pyzipper")
    target = io.BytesIO()
    with pyzipper.AESZipFile(target, "w", encryption=pyzipper.WZ_AES) as protected:
        protected.setpassword(PASSWORD)
        protected.writestr("locked.txt", b"flag{after_manual_retry}")
    middle = _zip({"inner.zip": _zip({"dir/planted.txt": b"flag{test_value} 192.0.2.33"}),
                   "locked.zip": target.getvalue()})
    return _zip({"middle.zip": middle})


def test_three_levels_encrypted_retry_in_case(system):
    _optional("yara")
    client, store, case_id, _, roles = system
    headers = roles["admin"]
    response = client.post(f"/api/cases/{case_id}/evidence", headers=headers,
                           files={"file": ("nested.zip", _nested())})
    assert response.status_code == 202
    evidence = response.json()["evidence_id"]
    assert Worker(store).process_one()
    route = f"/api/cases/{case_id}/artifacts"
    items = client.get(route, headers=headers, params={"limit": 200}).json()["items"]
    assert not any(item["value"] == "flag{after_manual_retry}" for item in items)
    hit = next(item for item in items if item["type"] == "yara_match" and item["value"] == "flag{test_value}")
    assert hit["location"]["path"] == "nested.zip -> middle.zip -> inner.zip -> dir/planted.txt"
    assert hit["location"]["archive_depth"] == 3
    assert hit["location"]["rule"] == "CTF_Flag"
    assert any(item["type"] == "ipv4" and item["value"] == "192.0.2.33" for item in items)
    locked = next(item for item in items if item["type"] == "encrypted_archive")
    assert locked["location"]["path"] == "nested.zip -> middle.zip -> locked.zip"
    assert re.fullmatch("[a-f0-9]{64}", locked["normalized_value"])
    with store.connect() as db:
        assert db.execute("SELECT count(*) FROM ai_runs WHERE case_id=? AND status='queued'", (case_id,)).fetchone()[0]

    retry = f"/api/evidence/{evidence}/archive-password"
    incorrect = client.post(retry, headers=headers, json={"password": "fixture-incorrect"})
    assert incorrect.json()["archive_status"] == "locked", incorrect.text
    reopened = client.post(retry, headers=headers, json={"password": PASSWORD.decode()})
    assert reopened.json()["archive_status"] == "complete", reopened.text
    items = client.get(route, headers=headers, params={"limit": 200}).json()["items"]
    assert any(item["value"] == "flag{after_manual_retry}" for item in items)
    assert not any(item["type"] == "encrypted_archive" for item in items)
    assert PASSWORD not in store.path.read_bytes()


def test_archive_limits_keep_completed_inventory(tmp_path: Path):
    sample = tmp_path / "limited.zip"
    sample.write_bytes(_zip({"a.zip": _zip({"b.zip": _zip({"large.txt": b"A" * 65_536})})}))
    ctx = Context(Settings(tmp_path, max_ratio=500, max_depth=2), tmp_path)
    items, _ = extract_file(sample, sample.name, ctx)
    assert any("archive_depth_limit" in warning for warning in ctx.warnings)
    assert len([item for item in items if item.type == "file_inventory"]) == 2
    with pytest.raises(LimitExceeded, match="archive_size_limit"):
        extract_file(sample, sample.name, Context(Settings(tmp_path, max_archive_bytes=8), tmp_path))
    ctx = Context(Settings(tmp_path, max_archive_bytes=1000, max_ratio=1000), tmp_path)
    items, _ = extract_file(sample, sample.name, ctx)
    assert any("archive_size_limit" in warning for warning in ctx.warnings)
    assert len([item for item in items if item.type == "file_inventory"]) == 2
    sample.write_bytes(_zip({"bomb.txt": b"B" * 65_536, "safe.txt": b"recover this sibling"}))
    ctx = Context(Settings(tmp_path), tmp_path)
    items, _ = extract_file(sample, sample.name, ctx)
    assert any(item.type == "file_inventory" and item.location["path"].endswith("safe.txt") for item in items)
    assert "archive_ratio_limit:bomb.txt" in ctx.warnings


@pytest.mark.parametrize(("suffix", "compress"), [("gz", gzip.compress), ("bz2", bz2.compress), ("xz", lzma.compress)])
def test_compressed_stream_is_an_evidence_file(tmp_path: Path, suffix, compress):
    sample = tmp_path / f"message.txt.{suffix}"
    data = b"inside a compressed stream"
    sample.write_bytes(compress(data))
    items, _ = extract_file(sample, sample.name, Context(Settings(tmp_path), tmp_path))
    inventory = next(item for item in items if item.type == "file_inventory")
    assert inventory.location["path"] == f"message.txt.{suffix} -> message.txt"
    assert inventory.location["hashes"]["sha1"] == hashlib.sha1(data).hexdigest()


def test_seven_zip(tmp_path: Path):
    py7zr = _optional("py7zr")
    sample = tmp_path / "fixture.7z"
    with py7zr.SevenZipFile(sample, "w", password="fixture") as package:
        package.writestr(b"planted payload", "dir/message.txt")
    output, _ = extract_file(sample, sample.name, Context(Settings(tmp_path), tmp_path))
    assert any(item.type == "encrypted_archive" for item in output)
    output, _ = extract_file(sample, sample.name, Context(Settings(tmp_path), tmp_path, password="fixture"))
    assert any(item.type == "file_inventory" and item.location["path"] == "fixture.7z -> dir/message.txt" for item in output)


def test_cpio_fallback(tmp_path: Path):
    try:
        import libarchive
    except (ImportError, OSError, AttributeError, TypeError):
        # libarchive-c can raise TypeError when the native DLL cannot be found.
        pytest.skip("native libarchive required")

    def entry(name: bytes, data: bytes) -> bytes:
        fields = [1, 0o100644, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name) + 1, 0]
        header = b"070701" + "".join(f"{value:08x}" for value in fields).encode() + name + b"\0"
        return header + b"\0" * (-len(header) % 4) + data + b"\0" * (-len(data) % 4)

    sample = tmp_path / "legacy.cpio"
    sample.write_bytes(entry(b"message.txt", b"191 bytes or less 192.0.2.64") + entry(b"TRAILER!!!", b""))
    output, parser = extract_file(sample, sample.name, Context(Settings(tmp_path), tmp_path))
    assert parser == "libarchive-v1"
    assert any(item.type == "ipv4" and item.value == "192.0.2.64" for item in output)


def test_local_hash_sets_mismatch_and_entropy(tmp_path: Path):
    data = bytes(range(256)) * 32
    digest = hashlib.sha256(data).hexdigest()
    csv_file = tmp_path / "NSRLFile.txt"
    csv_file.write_text(f"SHA-256,FileName\n{digest.upper()},fixture.bin\n", encoding="ascii")
    bad = tmp_path / "bad.txt"
    bad.write_text(digest, encoding="ascii")
    database = tmp_path / "known.sqlite3"
    build(database, [csv_file], [bad])
    sample = tmp_path / "nested.zip"
    sample.write_bytes(_zip({"hidden.jpg": data}))
    items, _ = extract_file(sample, sample.name, Context(Settings(tmp_path, known_hashes=str(database)), tmp_path))
    assert {"known_bad", "extension_mismatch", "high_entropy"} <= {item.type for item in items}
    assert not any(item.type == "known_good" for item in items)
    assert all(item.location["path"] == "nested.zip -> hidden.jpg" for item in items)


def test_sensitive_rule_and_image_size_are_located(tmp_path: Path):
    _optional("yara")
    from random import Random
    from PIL import Image

    image = io.BytesIO()
    Image.new("RGB", (2, 2)).save(image, format="PNG")
    sample = tmp_path / "triage.zip"
    sample.write_bytes(_zip({
        "suspicious.png": image.getvalue() + Random(42).randbytes(70_000),
        "credentials.txt": b"ghp_" + b"a" * 36,
    }))
    items, _ = extract_file(sample, sample.name, Context(Settings(tmp_path), tmp_path))
    match = next(item for item in items if item.type == "yara_match")
    assert match.value == "[redacted]" and match.pii
    assert match.location["rule"] == "Credential_Shapes" and match.location["byte_offset"] == 0
    image_flag = next(item for item in items if item.type == "possible_steganography")
    assert image_flag.location["path"] == "triage.zip -> suspicious.png"


def _command(*command):
    return subprocess.check_output(command, stderr=subprocess.STDOUT, text=True)


@pytest.mark.parametrize("layout", ["whole", "mbr-split", "ewf-compressed", "ewf-split"])
def test_ext2_live_deleted_and_unallocated_carve(tmp_path: Path, layout: str):
    _optional("pytsk3")
    for tool in ("dd", "mkfs.ext2", "debugfs", "blkls"):
        if not shutil.which(tool):
            pytest.skip(f"{tool} required for the synthetic ext2 image")
    if layout.startswith("ewf"):
        _optional("pyewf")
        if not shutil.which("ewfacquirestream"):
            pytest.skip("ewfacquirestream required for the synthetic EWF image")
    path = tmp_path / "fixture.dd"
    _command("dd", "if=/dev/zero", f"of={path}", "bs=1M", "count=8")
    _command("mkfs.ext2", "-q", "-F", "-b", "1024", str(path))
    live = tmp_path / "live.txt"
    live.write_text("live evidence 192.0.2.41", encoding="ascii")
    removed = tmp_path / "deleted.txt"
    removed.write_text("deleted evidence 192.0.2.42", encoding="ascii")
    nested = tmp_path / "inside.zip"
    nested.write_bytes(_zip({"sub.zip": _zip({"report.txt": b"embedded 192.0.2.89"})}))
    _command("debugfs", "-w", "-R", f"write {live} /live.txt", str(path))
    _command("debugfs", "-w", "-R", f"write {removed} /deleted.txt", str(path))
    _command("debugfs", "-w", "-R", f"write {nested} /inside.zip", str(path))
    _command("debugfs", "-w", "-R", "rm /deleted.txt", str(path))
    free = _command("debugfs", "-R", "ffb 1 7000", str(path))
    start = int(re.search(r"Free blocks?(?: found)?:\s*(\d+)", free, re.IGNORECASE)[1]) * 1024 + 19
    carved = b"\xff\xd8\xff\xe0fixture\xff\xd9"
    with path.open("r+b") as stream:
        stream.seek(start)
        stream.write(carved)
    total_bytes = path.stat().st_size
    partition_offset = 0
    if layout == "mbr-split":
        partition_offset = 2048 * 512
        mbr = bytearray(partition_offset)
        struct.pack_into("<B3xB3xII", mbr, 446, 0, 0x83, 2048, total_bytes // 512)
        mbr[510:512] = b"\x55\xaa"
        media = mbr + path.read_bytes()
        path = tmp_path / "fixture.001"
        path.write_bytes(media[:3 * 1024**2])
        path.with_suffix(".002").write_bytes(media[3 * 1024**2:])
        total_bytes = len(media)
    elif layout.startswith("ewf"):
        target = tmp_path / "container"
        compression = "fast" if layout == "ewf-compressed" else "none"
        with path.open("rb") as stream:
            subprocess.run(
                ["ewfacquirestream", "-q", "-f", "encase6", "-c", compression, "-S", "1048576",
                 "-t", str(target)],
                stdin=stream, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=True,
            )
        path = target.with_suffix(".E01")
        assert path.is_file()
        if layout == "ewf-split":
            assert target.with_suffix(".E02").is_file()
    progress = []
    ctx = Context(Settings(tmp_path), tmp_path, progress=lambda done, total: progress.append((done, total)))
    items, parser = extract_file(path, path.name, ctx)
    assert parser == "disk-image-v1"
    inventory = {item.normalized_value: item.location["container"][0] for item in items
                 if item.type == "file_inventory"}
    found = inventory[hashlib.sha256(live.read_bytes()).hexdigest()]
    assert found["path"] == "/live.txt" and not found["recovered_deleted"] and found["inode"]
    assert found["disk_offset"] >= found["partition_offset"] == partition_offset
    deleted = inventory[hashlib.sha256(removed.read_bytes()).hexdigest()]
    assert deleted["recovered_deleted"] and deleted["inode"]
    recovered = inventory[hashlib.sha256(carved).hexdigest()]
    assert recovered["disk_offset"] == partition_offset + start and recovered["inode"] is None
    assert any(total == total_bytes and done >= 1024**2 for done, total in progress)
    inside = next(item for item in items if item.type == "ipv4" and item.value == "192.0.2.89")
    assert [part["path"] for part in inside.location["container"]] == ["/inside.zip", "sub.zip", "report.txt"]


@pytest.mark.skipif(os.getenv("XEYE_TEST_LARGE_IMAGE") != "1", reason="opt-in multi-GB disk test")
def test_sparse_three_gib_image_streams_within_parser_memory_ceiling(tmp_path: Path):
    _optional("pytsk3")
    resource = _optional("resource")
    for tool in ("mkfs.ext2", "debugfs", "blkls"):
        if not shutil.which(tool):
            pytest.skip(f"{tool} required for the synthetic ext2 image")
    image = tmp_path / "large.dd"
    size = 3 * 1024**3
    with image.open("wb") as stream:
        stream.truncate(size)
    _command("mkfs.ext2", "-q", "-F", "-b", "4096", "-N", "4096", str(image))
    sample = tmp_path / "sample.txt"
    sample.write_text("large logical image fixture 192.0.2.55", encoding="ascii")
    _command("debugfs", "-w", "-R", f"write {sample} /sample.txt", str(image))
    readings = []
    ctx = Context(Settings(tmp_path), tmp_path, progress=lambda read, total: readings.append((read, total)))
    items, _ = extract_file(image, image.name, ctx)
    assert any(item.type == "ipv4" and item.value == "192.0.2.55" for item in items)
    assert readings[-1][1] == size and readings[-1][0] >= 2 * 1024**3
    assert resource.getrusage(resource.RUSAGE_SELF).ru_maxrss < 768 * 1024
