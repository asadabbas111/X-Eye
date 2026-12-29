"""Benchmark a fresh mixed upload, extraction and ordered timeline end to end."""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import shutil
import statistics
import tempfile
import time
from dataclasses import replace
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from .api import create_app
from .auth import add_user
from .config import Settings
from .samples import generate
from .store import Store, canonical
from .worker import Worker


def benchmark(root: Path, settings: Settings, repeat: int) -> dict[str, Any]:
    """Report measured ingestion and extraction rates for independent workspaces."""
    files = generate(root / "synthetic")
    tesseract = bool(shutil.which(settings.tesseract) or
                     (settings.tessdata and importlib.util.find_spec("tesserocr")))
    paths = files if tesseract else [path for path in files if path.name not in {"scan.pdf", "image.jpg"}]
    upload = [(path.name, path.read_bytes()) for path in paths]
    sha = {name: hashlib.sha256(data).hexdigest() for name, data in upload}
    measures = []
    for number in range(repeat):
        options = replace(settings, root=root / f"run-{number + 1}", timezone="UTC")
        store = Store(options)
        worker = Worker(store)
        with TestClient(create_app(options), base_url="http://127.0.0.1") as client:
            add_user(store, "bench", "local benchmark password", True)
            session = client.post("/api/session", json={"username": "bench", "password": "local benchmark password"})
            session.raise_for_status()
            headers = {"Authorization": "Bearer " + session.json()["token"]}
            response = client.post("/api/cases", headers=headers, json={"title": "Synthetic benchmark"})
            response.raise_for_status()
            case = response.json()["id"]
            prefix = f"/api/cases/{case}"
            start = time.perf_counter()
            batch = client.post(prefix + "/batches", headers=headers,
                                files=[("files", (name, data)) for name, data in upload])
            batch.raise_for_status()
            ingest_seconds = time.perf_counter() - start
            while worker.process_one():
                pass
            progress = client.get("/api/batches/" + batch.json()["batch_id"], headers=headers)
            progress.raise_for_status()
            report = progress.json()
            end = time.perf_counter()
            readings = client.get(prefix + "/timeline", headers=headers, params={"limit": 200})
            readings.raise_for_status()
            timeline = readings.json()["items"]
            assert [(item["timestamp"], item["id"]) for item in timeline] == sorted(
                (item["timestamp"], item["id"]) for item in timeline)
            status = {item["filename"]: item["status"] for item in report["items"]}
            expected = {"broken.json", "ratio-stand-in.zip"}
            assert report["progress"] == 100 and {name for name, value in status.items() if value == "failed"} == expected
            assert set(status) == set(sha)
            assert all(item["sha256"] == sha[item["filename"]] for item in timeline)
            with store.connect() as db:
                totals = db.execute("""SELECT count(*) AS artifacts,
                                      count(DISTINCT a.source_evidence_id) AS sources FROM artifacts a
                                      JOIN evidence e ON e.id=a.source_evidence_id
                                      JOIN blobs b ON b.sha256=e.sha256""").fetchone()
                assert totals["sources"] == len(upload) - len(expected)
            total = end - start
            measures.append({"seconds": round(total, 3), "ingest_seconds": round(ingest_seconds, 3),
                             "files_per_min": round(len(upload) * 60 / total, 1),
                             "successful_files_per_min": round((len(upload) - 2) * 60 / total, 1),
                             "artifacts": totals["artifacts"], "timeline_rows": len(timeline)})
    return {"files": len(upload), "bytes": sum(len(data) for _, data in upload),
            "ocr_included": tesseract, "expected_failures": 2, "runs": measures,
            "median_files_per_min": statistics.median(item["files_per_min"] for item in measures),
            "median_successful_files_per_min": statistics.median(item["successful_files_per_min"] for item in measures)}


def main() -> None:
    """Run in disposable storage and print a machine-readable result."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeat", type=int, default=3, choices=range(1, 11))
    parser.add_argument("--scratch", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=args.scratch) as temporary:
        print(canonical(benchmark(Path(temporary).resolve(), Settings.from_env(), args.repeat)))


if __name__ == "__main__":
    main()
