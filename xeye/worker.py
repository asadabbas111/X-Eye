"""Persisted job claims, integrity checks, parser runs and atomic findings."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import zlib
from dataclasses import asdict
from importlib import metadata
from pathlib import Path
from threading import Thread
from typing import Any, BinaryIO

from .models import EvidenceError, RetryableError
from .parser_limits import parser_job
from .store import Store, audit, canonical, log, uid, utcnow
from .vault import Vault, stream_hash

PACKAGES = ("pypdfium2", "Pillow", "python-docx", "extract-msg", "python-evtx", "defusedxml",
            "tldextract", "validators", "phonenumbers", "pycryptodome")
LIMIT_CACHE_BYTES = 2 * 1024 * 1024


def _stream_disk_input(source: Path, target: BinaryIO) -> None:
    # The receiving worker checks the digest even if a read stops early.
    try:
        with target, source.open("rb") as handle:
            shutil.copyfileobj(handle, target, 1024 * 1024)
    except OSError:
        pass


class Worker:
    """Claim jobs with a lease and commit results only while the lease is owned."""

    def __init__(self, store: Store) -> None:
        self.store = store
        self.settings = store.settings
        self.vault = Vault(store)
        self._version = self._fingerprint()

    def _fingerprint(self) -> str:
        root = Path(__file__).resolve().parent
        files = [*sorted((root / "parsers").glob("*.py")), *(
            root / name for name in ("indicators.py", "signatures.py", "times.py", "parse_process.py",
                                     "deep_scan.py", "default-triage.yar")
        )]
        source = {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in files}
        packages = {name: metadata.version(name) for name in PACKAGES}
        for name in ("python-magic", "python-magic-bin", "tesserocr", "pytsk3", "libewf-python",
                     "yara-python", "py7zr", "rarfile", "libarchive-c", "pyzipper"):
            try:
                packages[name] = metadata.version(name)
            except metadata.PackageNotFoundError:
                continue
        options = asdict(self.settings)
        options.pop("root")
        binary = shutil.which(self.settings.tesseract)
        digests: dict[str, str] = {}
        candidates = [Path(binary)] if binary else []
        if self.settings.tessdata or binary:
            data_root = Path(self.settings.tessdata) if self.settings.tessdata else Path(binary).parent / "tessdata"
            candidates.extend(data_root / f"{lang}.traineddata" for lang in self.settings.ocr_language.split("+"))
        for path in candidates:
            if path.is_file():
                with path.open("rb") as stream:
                    digests[path.name] = stream_hash(stream).sha256
        return hashlib.sha256(canonical({
            "source": source, "packages": packages, "tools": digests,
            "options": options, "python": sys.version.split()[0],
        }).encode()).hexdigest()

    def _claim(self) -> sqlite3.Row | None:
        now = time.time()
        with self.store.connect(write=True) as db:
            expired = db.execute(
                """SELECT j.*,e.case_id,e.sha256,b.md5 FROM jobs j JOIN evidence e ON e.id=j.evidence_id
                   JOIN blobs b ON b.sha256=e.sha256 WHERE j.status='running' AND j.lease_until<=?""", (now,),
            ).fetchall()
            for row in expired:
                self._failure(db, row, "worker_lease_expired", retryable=True, warnings=[])
            ready = db.execute(
                """SELECT id FROM jobs WHERE status IN ('queued','retry') AND available_at<=?
                   ORDER BY available_at,created_at,id LIMIT 1""", (now,),
            ).fetchone()
            if ready is None:
                return None
            return self.start(db, ready["id"])

    def start(self, db: sqlite3.Connection, job_id: str) -> sqlite3.Row:
        db.execute(
            """UPDATE jobs SET status='running',attempt=attempt+1,progress=10,lease_token=?,
               lease_until=?,processor_version=?,media_bytes_read=NULL,media_bytes_total=NULL WHERE id=?""",
            (uid(), time.time() + self.settings.parse_timeout + 120, self._version, job_id),
        )
        row = db.execute(
            """SELECT j.*,e.case_id,e.filename,e.sha256,b.md5,b.byte_count FROM jobs j
               JOIN evidence e ON e.id=j.evidence_id JOIN blobs b ON b.sha256=e.sha256 WHERE j.id=?""",
            (job_id,),
        ).fetchone()
        self._audit(db, row, "analysis.started", {"attempt": row["attempt"], "processor": self._version})
        return row

    @staticmethod
    def _audit(db: sqlite3.Connection, job: sqlite3.Row, action: str, details: dict[str, Any]) -> None:
        audit(db, job["run_as"], action, case_id=job["case_id"], evidence_id=job["evidence_id"],
              sha256=job["sha256"], md5=job["md5"], details={"job_id": job["id"], **details})

    def _failure(
        self, db: sqlite3.Connection, job: sqlite3.Row, code: str, *, retryable: bool, warnings: list[str],
    ) -> None:
        retry = retryable and job["attempt"] < job["max_attempts"]
        status = "retry" if retry else "failed"
        wait = min(120.0, self.settings.retry_base * 2 ** min(10, job["attempt"] - 1)) if retry else 0
        changed = db.execute(
            """UPDATE jobs SET status=?,error_code=?,warnings=?,progress=?,available_at=?,finished_at=?,
               lease_token=NULL,lease_until=NULL WHERE id=? AND status='running' AND lease_token=?""",
            (status, code, canonical(warnings), 0 if retry else 100, time.time() + wait,
             None if retry else utcnow(), job["id"], job["lease_token"]),
        ).rowcount
        if changed:
            self._audit(db, job, "analysis." + status, {"error_code": code, "attempt": job["attempt"]})
            log("job." + status, job=job["id"], code=code, attempt=job["attempt"])

    def _progress(self, job: sqlite3.Row, value: int) -> None:
        with self.store.connect(write=True) as db:
            db.execute("UPDATE jobs SET progress=? WHERE id=? AND lease_token=? AND status='running'",
                       (value, job["id"], job["lease_token"]))

    def _disk_progress(self, job: sqlite3.Row, done: int, total: int) -> None:
        if not 0 < done < 2**63 or not 0 < total < 2**63:
            return
        with self.store.connect(write=True) as db:
            db.execute(
                """UPDATE jobs SET progress=?,media_bytes_read=?,media_bytes_total=?
                   WHERE id=? AND lease_token=? AND status='running' AND COALESCE(media_bytes_read,0)<?""",
                (35 + min(44, 44 * done // total), done, total, job["id"], job["lease_token"], done),
            )

    def _run_parser(self, job: sqlite3.Row, source: Path, result_path: Path,
                    password: str | None = None) -> dict[str, Any]:
        settings = asdict(self.settings)
        settings["root"] = str(source.parent)
        for name in ("yara_rules", "known_hashes"):
            if settings[name]:
                settings[name] = str(Path(settings[name]).resolve())
        progress_path = source.parent / "progress"
        request = {"input": str(source), "output": str(result_path), "filename": job["filename"],
                   "settings": settings, "password": password, "progress": str(progress_path)}
        command = [sys.executable, "-B", "-m", "xeye.parse_process"]
        env_names = {"PATH", "SYSTEMROOT", "WINDIR", "XEYE_PARSER_SECCOMP", "XEYE_PARSER_LANDLOCK",
                     "LANG", "LC_ALL", "PYTHONPATH", "TESSDATA_PREFIX", "LIBARCHIVE"}
        parser_env = {name: value for name, value in os.environ.items() if name.upper() in env_names}
        parser_env.update(dict.fromkeys(("TEMP", "TMP", "TMPDIR"), str(source.parent)))
        try:
            linux_python = os.getenv("XEYE_WSL_PYTHON")
            suffix = Path(job["filename"]).suffix.lower()
            stream_image = False
            if os.name == "nt" and linux_python and suffix in {
                ".dd", ".img", ".raw", ".001", ".e01", ".ex01",
            }:
                request["verified_sha256"] = job["sha256"]
                command = self._disk_wsl_command(request, settings, linux_python)
                # Large images use disk-backed staging after the pipe failed at multi-GiB size.
                stream_image = (password is None and suffix in {".dd", ".img", ".raw"}
                                and source.stat().st_size <= 1024**3)
            payload = canonical(request).encode()
            if stream_image:
                # Pipe single raw images to WSL without a long sequence of DrvFS reads.
                control = result_path.with_name("parser-request.json")
                control.write_bytes(payload)
                command.append(request["output"].rsplit("/", 1)[0] + "/" + control.name)
            with subprocess.Popen(
                command, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=parser_env,
            ) as process:
                transfer = None
                try:
                    with parser_job(process):
                        if stream_image:
                            assert process.stdin is not None
                            transfer = Thread(target=_stream_disk_input, args=(source, process.stdin), daemon=True)
                            transfer.start()
                        deadline = time.monotonic() + self.settings.parse_timeout
                        pending = payload
                        while True:
                            try:
                                wait = min(1, max(0, deadline - time.monotonic()))
                                if stream_image:
                                    process.wait(timeout=wait)
                                else:
                                    process.communicate(pending, timeout=wait)
                                break
                            except subprocess.TimeoutExpired:
                                if time.monotonic() >= deadline:
                                    raise
                                pending = None
                                try:
                                    done, total = map(int, progress_path.read_text(encoding="ascii").split())
                                    self._disk_progress(job, done, total)
                                except (OSError, ValueError):
                                    pass
                finally:
                    if process.poll() is None:
                        process.kill()
                    if transfer is not None:
                        transfer.join(timeout=10)
                returncode = process.returncode
        except subprocess.TimeoutExpired as error:
            raise RetryableError("parser_process_timeout") from error
        except subprocess.CalledProcessError as error:
            raise RetryableError("parser_wsl_path_unavailable") from error
        except OSError as error:
            raise RetryableError("parser_process_start_failed") from error
        if returncode or not result_path.is_file():
            raise EvidenceError("parser_process_crashed")
        if progress_path.is_file():
            try:
                self._disk_progress(job, *map(int, progress_path.read_text(encoding="ascii").split()))
            except (OSError, TypeError, ValueError):
                pass
        return json.loads(result_path.read_bytes())

    def _disk_wsl_command(self, request: dict[str, Any], settings: dict[str, Any],
                          linux_python: str) -> list[str]:
        """Hand WSL the verified working copy and keep custody in the Windows worker."""
        wsl = Path(os.environ["SystemRoot"]) / "System32" / "wsl.exe"
        command = [str(wsl), "--distribution", os.getenv("XEYE_WSL_DISTRO", "Ubuntu")]

        def linux_path(path: str) -> str:
            output = subprocess.run(
                [*command, "--exec", "/usr/bin/wslpath", "-a", "-u", path],
                capture_output=True, check=True, timeout=15, encoding="utf-8",
            ).stdout.strip()
            if not output.startswith("/") or "\n" in output:
                raise OSError("Invalid WSL path")
            return output

        root = linux_path(settings["root"])
        settings["root"] = root
        for name in ("input", "output", "progress"):
            request[name] = root + "/" + Path(request[name]).name
        for name in ("yara_rules", "known_hashes", "tessdata"):
            if settings[name] and Path(settings[name]).exists():
                settings[name] = linux_path(settings[name])
            else:
                settings[name] = ""
        tools = os.getenv("XEYE_WSL_TSK_ROOT")
        runtime = ["LANG=C.UTF-8"]
        path = "/usr/bin:/bin"
        if tools:
            path = f"{tools}/usr/bin:{path}"
            runtime.extend((f"XEYE_PARSER_TSK_ROOT={tools}",
                            f"LD_LIBRARY_PATH={tools}/usr/lib/x86_64-linux-gnu"))
        project = os.getenv("XEYE_WSL_PROJECT")
        if not project or not project.startswith("/"):
            raise OSError("Missing Linux parser project directory")
        return [
            *command, "--cd", project, "--exec", "/usr/bin/env", "-i", f"PATH={path}", *runtime,
            "/usr/bin/timeout", "--kill-after=2s", f"{max(1, self.settings.parse_timeout - 3)}s",
            linux_python, "-B", "-m", "xeye.wsl_disk_job",
        ]

    def _cache_key(self, job: sqlite3.Row) -> str:
        return hashlib.sha256(canonical((job["sha256"], job["filename"], self._version)).encode()).hexdigest()

    def _load_cached(self, key: str) -> dict[str, Any] | None:
        with self.store.connect() as db:
            row = db.execute("SELECT payload FROM extraction_cache WHERE cache_key=?", (key,)).fetchone()
        if row:
            try:
                codec = zlib.decompressobj()
                decoded = codec.decompress(row["payload"], 48 * 1024 * 1024 + 1)
                if codec.eof and len(decoded) <= 48 * 1024 * 1024:
                    return json.loads(decoded)
            except (ValueError, zlib.error):
                pass
        return None

    def _finish(self, job: sqlite3.Row, result: dict[str, Any], key: str | None, cached: bool) -> None:
        stamp = utcnow()
        encoded = None if cached or key is None else zlib.compress(canonical(result).encode(), level=3)
        with self.store.connect(write=True) as db:
            changed = db.execute(
                """UPDATE jobs SET status='succeeded',progress=100,parser=?,warnings=?,error_code=NULL,
                   finished_at=?,lease_token=NULL,lease_until=NULL
                   WHERE id=? AND status='running' AND lease_token=? AND lease_until>?""",
                (result["parser"], canonical(result["warnings"]), stamp, job["id"], job["lease_token"], time.time()),
            ).rowcount
            if not changed:
                return
            db.executemany(
                """INSERT INTO artifacts VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                ((uid(), job["case_id"], job["id"], art["type"], art["value"], art["normalized_value"],
                  job["evidence_id"], canonical(art["location"]), art["timestamp"], art["original_timezone"],
                  art["extraction_method"], art["confidence"], int(art["pii"]), stamp)
                 for art in result["artifacts"]),
            )
            if encoded is not None and len(encoded) <= LIMIT_CACHE_BYTES and not result["warnings"]:
                db.execute("INSERT OR REPLACE INTO extraction_cache VALUES(?,?,?)", (key, encoded, stamp))
                db.execute("""DELETE FROM extraction_cache WHERE cache_key IN (
                            SELECT cache_key FROM extraction_cache ORDER BY created_at DESC,cache_key
                            LIMIT -1 OFFSET 32)""")
            self._audit(db, job, "analysis.completed",
                        {"parser": result["parser"], "artifacts": len(result["artifacts"]), "cached": cached})
            self._queue_entity_review(db, job)
        log("job.succeeded", job=job["id"], artifacts=len(result["artifacts"]), cached=cached)

    def _queue_entity_review(self, db: sqlite3.Connection, job: sqlite3.Row) -> None:
        public = db.execute("SELECT 1 FROM public_receipts WHERE evidence_id=?", (job["evidence_id"],)).fetchone()
        if public:
            statement = "SELECT id FROM artifacts WHERE job_id=? AND type!='timestamp' ORDER BY id LIMIT 200"
        else:
            statement = """SELECT id FROM artifacts WHERE job_id=?
                           AND type IN ('text','ocr_text','mail_subject','mail_body','chat_message','syslog_event',
                                        'web_access','windows_event','json','csv_row','document_text','sqlite_row')
                           AND json_array_length(location,'$.container')>0
                           AND COALESCE(json_extract(location,'$.container[#-1].hash_verdict'),'')!='good'
                           ORDER BY id"""
        scoped = [row[0] for row in db.execute(statement, (job["id"],))]
        for start in range(0, len(scoped), 200):
            run_id = uid()
            db.execute(
                """INSERT INTO ai_runs(id,case_id,user_id,mode,artifact_ids,status,progress,created_at)
                   VALUES(?,?,?,'analysis',?,'queued',0,?)""",
                (run_id, job["case_id"], job["run_as"], canonical(scoped[start:start + 200]), utcnow()),
            )
            action = "research.entity_review_queued" if public else "analysis.extracted_text_review_queued"
            self._audit(db, job, action, {"run_id": run_id})

    def _authorize(self, job) -> None:
        """Recheck account and case permissions before analysis and publication."""
        from .auth import Actor, AccessDenied, require_case
        with self.store.connect() as db:
            user=db.execute("SELECT u.*,r.role FROM users u JOIN user_security r ON r.user_id=u.id WHERE u.id=?",(job["run_as"],)).fetchone()
            try:
                if user is None:
                    raise AccessDenied()
                require_case(db,Actor(user["id"],user["username"],bool(user["admin"]),user["role"]),job["case_id"],"investigator")
            except AccessDenied as error:
                raise EvidenceError("case_access_revoked") from error

    def process_one(self) -> bool:
        """Process one available run and report whether the queue had work."""
        job = self._claim()
        if job is None:
            return False
        self.process_job(job)
        return True

    def process_job(self, job: sqlite3.Row, password: str | None = None) -> None:
        warnings: list[str] = []
        try:
            self._authorize(job)
            with tempfile.TemporaryDirectory(dir=self.settings.root / "scratch") as scratch:
                source = self._verified_input(job, Path(scratch))
                self._progress(job, 35)
                key = (None if password or self.settings.yara_rules or self.settings.known_hashes
                       or Path(job["filename"]).suffix.lower() in {".001", ".dd", ".img", ".raw", ".e01", ".ex01"}
                       else self._cache_key(job))
                cached = self._load_cached(key) if key else None
                if cached is not None:
                    result = cached
                elif password:
                    result = self._run_parser(job, source, Path(scratch) / "result", password)
                else:
                    result = self._run_parser(job, source, Path(scratch) / "result")
                warnings = result["warnings"]
                if "error" in result:
                    error = RetryableError if result["retryable"] else EvidenceError
                    raise error(result["error"])
                self._progress(job, 80)
                self._authorize(job)
                self._finish(job, result, key, cached is not None)
        except (EvidenceError, RetryableError, OSError, sqlite3.OperationalError) as error:
            known = isinstance(error, (EvidenceError, RetryableError))
            with self.store.connect(write=True) as db:
                self._failure(db, job, str(error) if known else "worker_io_error",
                              retryable=password is None and not isinstance(error, EvidenceError), warnings=warnings)

    def _verified_input(self, job: sqlite3.Row, scratch: Path) -> Path:
        from .parsers.disk_images import segment_number

        filename = job["filename"]
        suffix = Path(filename).suffix.lower()
        purpose = f"analysis:{job['id']}"
        source = scratch / "evidence"
        if suffix in {".001", ".e01", ".ex01"}:
            with self.store.connect() as db:
                siblings = db.execute(
                    """SELECT i.filename,i.evidence_id,e.case_id,e.sha256,b.md5,b.byte_count
                       FROM batch_items self JOIN batch_items i ON i.batch_id=self.batch_id
                       LEFT JOIN evidence e ON e.id=i.evidence_id LEFT JOIN blobs b ON b.sha256=e.sha256
                       WHERE self.evidence_id=? AND i.ordinal!=self.ordinal""", (job["evidence_id"],),
                ).fetchall()
            source = source.with_suffix(suffix)
            segments = [(number, item) for item in siblings
                        if (number := segment_number(filename, item["filename"])) is not None]
            if sorted(number for number, _ in segments) != list(range(2, len(segments) + 2)):
                raise EvidenceError("disk_image_missing_or_duplicate_segment")
            for _, item in segments:
                if not item["evidence_id"] or item["case_id"] != job["case_id"]:
                    raise EvidenceError("disk_image_segment_unavailable")
                destination = source.with_suffix(Path(item["filename"]).suffix.lower())
                self.vault.verified_copy(item, destination, job["run_as"], purpose)
        self.vault.verified_copy(job, source, job["run_as"], purpose)
        return source

    def serve(self, interval: float = 0.5) -> None:
        """Poll until interrupted, keeping transient database faults local."""
        while True:
            try:
                if self.process_one():
                    continue
            except sqlite3.OperationalError:
                log("worker.database_unavailable")
            time.sleep(interval)
