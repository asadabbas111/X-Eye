"""Move a verified Windows working copy into a restricted Linux parser job."""

from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
from contextlib import nullcontext
from time import monotonic
from pathlib import Path
from typing import BinaryIO

from .parsers.disk_images import segment_paths
from .parse_process import MAX_RESULT_BYTES
from .vault import stream_hash


class _SparseDiskCopy:
    """Write zero-filled blocks as holes without changing the logical image."""

    def __init__(self, target: BinaryIO) -> None:
        self.target = target

    def write(self, chunk: bytes) -> int:
        if chunk.count(0) == len(chunk):
            self.target.seek(len(chunk), os.SEEK_CUR)
            return len(chunk)
        return self.target.write(chunk)


def main() -> int:
    signal.signal(signal.SIGTERM, _stop)
    streamed = len(sys.argv) == 2
    request = json.loads(Path(sys.argv[1]).read_bytes()) if streamed else json.load(sys.stdin)
    timeout = request["settings"]["parse_timeout"]
    reserve = min(timeout / 4, request["settings"]["ocr_timeout"] + 16)
    request["disk_deadline"] = monotonic() + timeout - reserve
    source = Path(request["input"])
    output = Path(request["output"])
    progress = Path(request["progress"])
    expected = request.pop("verified_sha256", None)
    paths = [source] if streamed else segment_paths(source)
    with tempfile.TemporaryDirectory(prefix="xeye-disk-", dir="/var/tmp") as directory:
        scratch = Path(directory)
        for path in paths:
            input_file = nullcontext(sys.stdin.buffer) if streamed else path.open("rb")
            with input_file as original, (scratch / path.name).open("xb") as copy:
                target = _SparseDiskCopy(copy)
                digest = stream_hash(original, target) if path == source and expected else None
                if digest is None:
                    shutil.copyfileobj(original, target, 1024 * 1024)
                copy.truncate()
            if digest is not None and digest.sha256 != expected:
                output.write_text(json.dumps({"error": "wsl_input_integrity_mismatch",
                                              "retryable": False, "warnings": []}), encoding="utf-8")
                return 0
        settings = request["settings"]
        settings["root"] = directory
        tessdata = settings["tessdata"]
        settings["tessdata"] = ""
        if tessdata:
            language_dir = scratch / "tessdata"
            language_dir.mkdir()
            for language in settings["ocr_language"].split("+"):
                if not re.fullmatch(r"[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*", language):
                    continue
                filename = f"{language}.traineddata"
                source_data = Path(tessdata) / filename
                if source_data.is_file():
                    target_data = language_dir / filename
                    target_data.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(source_data, target_data)
            settings["tessdata"] = str(language_dir)
        for option in ("yara_rules", "known_hashes"):
            if settings[option]:
                config_copy = scratch / option
                shutil.copyfile(settings[option], config_copy)
                settings[option] = str(config_copy)
        child_progress = scratch / "progress"
        child_output = scratch / "result"
        request.update(input=str(scratch / source.name), output=str(child_output), progress=str(child_progress))
        child_env = os.environ.copy()
        child_env.update(dict.fromkeys(("TEMP", "TMP", "TMPDIR"), directory))
        child_env["XEYE_PARSER_LANDLOCK"] = "1"
        child_env["XEYE_PARSER_SECCOMP"] = "1"
        child_env["OMP_THREAD_LIMIT"] = "1"
        # RLIMIT_NPROC counts all threads under the WSL user's real UID.
        tasks = subprocess.check_output(["/usr/bin/ps", "-U", str(os.getuid()), "-L", "-o", "lwp="])
        child_env["XEYE_PARSER_UID_TASKS"] = str(len(tasks.splitlines()))
        with subprocess.Popen([sys.executable, "-B", "-m", "xeye.parse_process"],
                              stdin=subprocess.PIPE, env=child_env) as child:
            pending = json.dumps(request).encode()
            try:
                while True:
                    try:
                        child.communicate(pending, timeout=1)
                    except subprocess.TimeoutExpired:
                        pending = None
                        _relay_progress(child_progress, progress)
                    else:
                        break
            finally:
                if child.poll() is None:
                    child.kill()
            if child.returncode or not child_output.is_file() or child_output.stat().st_size > MAX_RESULT_BYTES:
                return 1
        _relay_progress(child_progress, progress)
        shutil.copyfile(child_output, output)
    return 0


def _stop(signum, frame):
    raise SystemExit(128 + signum)


def _relay_progress(source: Path, destination: Path) -> None:
    try:
        value = source.read_bytes()
        if len(value) > 128:
            return
        temporary = destination.with_suffix(".wsl-tmp")
        temporary.write_bytes(value)
        os.replace(temporary, destination)
    except OSError:
        pass


if __name__ == "__main__":
    sys.exit(main())
