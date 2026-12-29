"""Validate indicators, time handling and extraction safety rules."""

from __future__ import annotations

import io
import re
import sqlite3
import tarfile
import zipfile
from pathlib import Path

import pytest

from xeye.config import Settings
from xeye.indicators import indicators, is_btc, is_eth
from xeye.models import EvidenceError
from xeye.parsers import BaseParser, extract_file
from xeye.parsers.archives import member_name
from xeye.parsers.base import Context, LimitExceeded
from xeye.times import normalize_time


def test_indicator_validation_and_exact_span():
    source = (
        "hxxps[:]//Example[.]org/CaseSensitive analyst[at]example[.]org 192[.]0[.]2[.]5 "
        "2001:0db8::1 999.0.0.1 +1 202-555-0123 aa-bb-cc-dd-ee-ff user=Analyst "
        r"HKLM\Software\Example, C:\Users\Analyst\file.log; /var/log/event.log "
        "CVE-2024-12345 d41d8cd98f00b204e9800998ecf8427e "
        "0123456789abcdef0123456789abcdef01234567 "
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    )
    rows = list(indicators(source))
    for _, original, _, start, end in rows:
        assert source[start:end] == original
    values = {(kind, normalized) for kind, _, normalized, *_ in rows}
    assert {("url", "https://example.org/CaseSensitive"), ("email", "analyst@example.org"),
            ("ipv4", "192.0.2.5"), ("ipv6", "2001:db8::1"), ("phone", "+12025550123"),
            ("mac", "aa:bb:cc:dd:ee:ff"), ("username", "Analyst"), ("cve", "CVE-2024-12345"),
            ("registry_key", r"HKLM\SOFTWARE\EXAMPLE"), ("file_path", r"C:\Users\Analyst\file.log"),
            ("file_path", "/var/log/event.log")} <= values
    assert {"md5", "sha1", "sha256"} <= {kind for kind, _ in values}
    assert not any("999.0.0.1" == normalized for _, normalized in values)


def test_wallet_checksums():
    assert is_btc("1BoatSLRHtKNngkdXEeobR76b53LETtpyT")
    assert not is_btc("1BoatSLRHtKNngkdXEeobR76b53LETtpyU")
    assert is_btc("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")
    assert not is_btc("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5")
    assert is_eth("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed")
    assert not is_eth("0x5aaeb6053F3E94C9b9A09f33669435E7Ef1BeAed")


def test_timeline_keeps_timezone_and_abstains_on_ambiguous_time():
    assert normalize_time("2026-04-18T10:00:00+05:00") == ("2026-04-18T05:00:00.000000+00:00", "+05:00")
    assert normalize_time("2026-11-01T01:30:00", "America/New_York") == (None, "America/New_York")
    assert normalize_time("Sat, 18 Apr 2026 10:00:00 -0000", "UTC") == (None, None)
    assert normalize_time("2026-04-18T08:30:00") == (None, None)
    assert normalize_time("2026-04-18T10:00:00.1234567Z")[0] == "2026-04-18T10:00:00.123456+00:00"


@pytest.mark.parametrize("name", ["../outside.txt", "/outside.txt", "C:/temp.txt", "folder\\outside.txt", "a//b", "x\0y"])
def test_reject_unsafe_logical_archive_names(name):
    with pytest.raises(EvidenceError, match="unsafe_archive_path"):
        member_name(name)


def _archive(contents: bytes, field: str = "data.txt") -> bytes:
    target = io.BytesIO()
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as package:
        package.writestr(field, contents)
    return target.getvalue()


def test_archive_integrity_limits_and_partial_members(tmp_path: Path):
    assert len({p.method for p in BaseParser.registry}) == len(BaseParser.registry) >= 13
    nested = tmp_path / "archive"
    nested.write_bytes(_archive(_archive(_archive(b"notes")), "another.zip"))
    ctx = Context(Settings(tmp_path, max_depth=1), tmp_path)
    items, _ = extract_file(nested, "nested.zip", ctx)
    assert "archive_member_skipped:archive_depth_limit" in ctx.warnings
    assert any(item.type == "file_inventory" for item in items)
    nested.write_bytes(_archive(b"X" * 8192))
    with pytest.raises(LimitExceeded, match="archive_ratio_limit"):
        extract_file(nested, "stand-in.zip", Context(Settings(tmp_path), tmp_path))
    with zipfile.ZipFile(nested, "w") as archive:
        archive.writestr("bad.json", '{"broken":')
        archive.writestr("good.txt", "reachable 192.0.2.99")
    ctx = Context(Settings(tmp_path), tmp_path)
    items, parser = extract_file(nested, "mixed.zip", ctx)
    assert parser == "zip-v1"
    assert "archive_member_skipped:corrupt_json" in ctx.warnings
    ip = next(item for item in items if item.type == "ipv4")
    assert ip.location["container"][0]["path"] == "good.txt"
    assert re.fullmatch(r"[0-9a-f]{64}", ip.location["container"][0]["sha256"])


def test_tar_skips_symlink(tmp_path: Path):
    path = tmp_path / "sample.tar"
    with tarfile.open(path, "w") as archive:
        link = tarfile.TarInfo("sample-link")
        link.type = tarfile.SYMTYPE
        link.linkname = "regular.txt"
        archive.addfile(link)
        body = b"203.0.113.4"
        member = tarfile.TarInfo("regular.txt")
        member.size = len(body)
        archive.addfile(member, io.BytesIO(body))
    ctx = Context(Settings(tmp_path), tmp_path)
    items, _ = extract_file(path, path.name, ctx)
    assert "non_regular_tar_member" in ctx.warnings
    assert any(item.type == "ipv4" for item in items)
