"""Build an indexed, local triage hash database from NSRL and analyst entries."""

from __future__ import annotations

import argparse
import csv
import re
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path

DIGEST = re.compile(r"(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})")
ALGORITHMS = {"sha256", "sha1", "md5"}


def _read_nsrl(path: Path):
    with path.open("rb") as stream:
        sqlite = stream.read(16) == b"SQLite format 3\0"
    if sqlite:
        with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as source:
            columns = {row[1].lower() for row in source.execute('PRAGMA table_info("FILE")')}
            selected = sorted(columns & ALGORITHMS)
            if not selected:
                raise ValueError("NSRL database is missing the FILE hash columns")
            for row in source.execute(f'SELECT {", ".join(selected)} FROM "FILE"'):
                yield from row
        return
    with path.open(encoding="utf-8-sig", errors="replace", newline="") as stream:
        reader = csv.DictReader(stream)
        columns = [name for name in reader.fieldnames or [] if name.lower().replace("-", "") in ALGORITHMS]
        if not columns:
            raise ValueError("NSRL CSV is missing its digest columns")
        for row in reader:
            for column in columns:
                yield row[column]


def _read_lines(path: Path):
    with path.open(encoding="utf-8-sig") as stream:
        for line in stream:
            value = line.partition("#")[0].strip()
            if value:
                yield value.split()[0]


def _entries(values, verdict: str):
    for value in values:
        if isinstance(value, bytes):
            digest = value.hex()
        else:
            digest = value.strip().lower() if isinstance(value, str) else ""
        if DIGEST.fullmatch(digest):
            yield digest, verdict
        elif verdict == "bad":
            raise ValueError("Known-bad list contains an invalid digest")


def build(output: Path, nsrl: list[Path], bad: list[Path]) -> None:
    """Publish a complete, standalone replacement only after successful import."""
    with tempfile.TemporaryDirectory(dir=output.parent) as folder:
        staging = Path(folder) / "hashes.sqlite3"
        with closing(sqlite3.connect(staging)) as target, target:
            target.execute(
                """CREATE TABLE hashes(digest TEXT NOT NULL, verdict TEXT NOT NULL
                   CHECK (verdict IN ('good','bad')), PRIMARY KEY(digest,verdict)) WITHOUT ROWID"""
            )
            for paths, read, verdict in ((nsrl, _read_nsrl, "good"), (bad, _read_lines, "bad")):
                for path in paths:
                    target.executemany("INSERT OR IGNORE INTO hashes VALUES(?,?)", _entries(read(path), verdict))
        staging.replace(output)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--nsrl", type=Path, action="append", default=[])
    parser.add_argument("--bad", type=Path, action="append", default=[])
    arguments = parser.parse_args()
    if not arguments.nsrl and not arguments.bad:
        parser.error("Specify at least one --nsrl or --bad input")
    build(arguments.output, arguments.nsrl, arguments.bad)


if __name__ == "__main__":
    main()
