"""Generate harmless, synthetic evidence covering the Phase 2 pipeline."""

from __future__ import annotations

import argparse
import io
import sqlite3
import tarfile
import zipfile
from contextlib import closing
from pathlib import Path

from docx import Document
from PIL import Image, ImageDraw, ImageFont


def _text_pdf(path: Path) -> None:
    content = b"BT /F1 18 Tf 30 120 Td (Synthetic evidence 192.0.2.5) Tj ET"
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Count 1 /Kids [3 0 R] >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 420 200] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        b"<< /Length " + str(len(content)).encode() + b" >>\nstream\n" + content + b"\nendstream",
    ]
    data = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for index, obj in enumerate(objects, 1):
        offsets.append(len(data))
        data.extend(f"{index} 0 obj\n".encode() + obj + b"\nendobj\n")
    xref = len(data)
    data.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode())
    for offset in offsets[1:]:
        data.extend(f"{offset:010d} 00000 n \n".encode())
    data.extend(f"trailer\n<< /Root 1 0 R /Size {len(offsets)} >>\nstartxref\n{xref}\n%%EOF\n".encode())
    path.write_bytes(data)


def generate(directory: Path) -> list[Path]:
    """Write deterministic sample contents to a new directory."""
    directory.mkdir(parents=True, exist_ok=False)
    payloads = {
        "notes.txt": "2026-04-18T10:00:00+05:00 user=analyst 192.0.2.5 hxxps[:]//example[.]org/Alpha\n"
                     "2001:db8::1 +12025550123 00:1A:2B:3C:4D:5E CVE-2024-12345\n",
        "markdown.md": "# Synthetic observations\n2026-04-18T09:00:00Z analyst@example.org\n",
        "structured.json": '{"timestamp":"2026-04-18T08:00:00Z","url":"https://example.org/alpha"}',
        "records.csv": "timestamp,event\n2026-04-18T03:00:00Z,203.0.113.10\n",
        "autopsy-listing.csv": "Name,Modified Time,MD5 Hash\nsample.txt,2026-04-18T02:00:00Z,"
                               "d41d8cd98f00b204e9800998ecf8427e\n",
        "network.syslog": "<34>1 2026-04-18T07:00:00Z example.org service 123 ID47 - 198.51.100.4\n",
        "access.log": '192.0.2.5 - - [18/Apr/2026:02:00:00 +0500] "GET /Alpha HTTP/1.1" 200 17\n',
        "WhatsApp.txt": "18/04/2026, 10:15 - Test Analyst: analyst@example.org\nSynthetic continuation\n",
        "telegram.json": '{"messages":[{"from":"Synthetic","date_unixtime":"1776504000","text":"192.0.2.9"}]}',
        "telegram.txt": "[2026-04-18T05:01:00Z] Synthetic: 198.51.100.7\n",
        "message.eml": "From: analyst@example.org\nTo: observer@example.net\n"
                       "Date: Sat, 18 Apr 2026 10:00:00 +0500\nSubject: Synthetic example\n"
                       "Content-Type: text/plain; charset=UTF-8\n\nIndicator 203.0.113.2\n",
        "broken.json": '{"incomplete":',
    }
    for filename, content in payloads.items():
        (directory / filename).write_text(content, encoding="utf-8", newline="\n")
    document = Document()
    document.add_paragraph("Synthetic report 198.51.100.10")
    table = document.add_table(rows=1, cols=1)
    table.cell(0, 0).text = "2026-04-18T06:00:00Z"
    document.save(directory / "report.docx")
    _text_pdf(directory / "text.pdf")
    _text_pdf(directory / "renamed.txt")
    image = Image.new("RGB", (840, 190), "white")
    ImageDraw.Draw(image).text((30, 45), "Synthetic evidence 192.0.2.50", fill="black",
                               font=ImageFont.load_default(size=42))
    exif = Image.Exif()
    exif[306] = "2026:04:18 05:00:00"
    exif[36880] = "+00:00"
    image.save(directory / "image.jpg", exif=exif, quality=95)
    image.save(directory / "scan.pdf", resolution=110)
    image.close()
    with closing(sqlite3.connect(directory / "chrome.sqlite")) as db, db:
        db.executescript(
            """CREATE TABLE urls(id INTEGER PRIMARY KEY,url TEXT,title TEXT);
               CREATE TABLE visits(id INTEGER PRIMARY KEY,url INTEGER,visit_time INTEGER);
               INSERT INTO urls VALUES(1,'https://example.org/Chrome','Synthetic');
               INSERT INTO visits VALUES(1,1,13421044800000000);"""
        )
    with closing(sqlite3.connect(directory / "places.sqlite")) as db, db:
        db.executescript(
            """CREATE TABLE moz_places(id INTEGER PRIMARY KEY,url TEXT,title TEXT);
               CREATE TABLE moz_historyvisits(id INTEGER PRIMARY KEY,place_id INTEGER,visit_date INTEGER);
               INSERT INTO moz_places VALUES(1,'https://example.org/Firefox','Synthetic');
               INSERT INTO moz_historyvisits VALUES(1,1,1776504000000000);"""
        )
    tar_bytes = io.BytesIO()
    payload = b"2026-04-18T01:00:00Z nested member 192.0.2.9\n"
    info = tarfile.TarInfo("logs/member.txt")
    info.size = len(payload)
    with tarfile.open(fileobj=tar_bytes, mode="w") as package:
        package.addfile(info, io.BytesIO(payload))
    (directory / "listings.tar").write_bytes(tar_bytes.getvalue())
    with zipfile.ZipFile(directory / "nested.zip", "w", zipfile.ZIP_DEFLATED) as package:
        package.writestr("archives/listings.tar", tar_bytes.getvalue())
        package.writestr("readme.txt", "Synthetic nested fixture")
    with zipfile.ZipFile(directory / "ratio-stand-in.zip", "w", zipfile.ZIP_DEFLATED) as package:
        # Only 8 KiB expands. This safely crosses the default metadata ratio limit.
        package.writestr("repeat.txt", b"A" * 8192)
    return sorted(directory.iterdir())


def main() -> None:
    """Create a mixed evidence folder at a new path."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    print(f"Created {len(generate(args.directory))} synthetic files in {args.directory}")


if __name__ == "__main__":
    main()
