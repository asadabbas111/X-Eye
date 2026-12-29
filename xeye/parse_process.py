"""One bounded extraction run in a disposable local subprocess."""

from __future__ import annotations

import json
import sys
import os
from time import monotonic
from dataclasses import asdict
from pathlib import Path

from .config import Settings
from .models import Artifact, EvidenceError, RetryableError
from .parser_limits import linux_block_network, linux_restrict_files

MAX_RESULT_BYTES = 48 * 1024 * 1024


def _json_bytes(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=True, separators=(",", ":")).encode("utf-8")


def _write_findings(output: Path, artifacts: list[Artifact], parser: str, warnings: list[str]) -> None:
    prefix = b'{"artifacts":['
    suffix = b'],' + _json_bytes({"parser": parser, "warnings": warnings})[1:]
    limited_suffix = b'],' + _json_bytes({
        "parser": parser, "warnings": [*warnings, "result_size_limit: additional findings omitted"],
    })[1:]
    remaining = MAX_RESULT_BYTES - len(prefix) - len(limited_suffix)
    with output.open("wb") as handle:
        handle.write(prefix)
        for index, artifact in enumerate(artifacts):
            entry = _json_bytes(asdict(artifact))
            if index:
                entry = b"," + entry
            if len(entry) > remaining:
                handle.write(limited_suffix)
                return
            handle.write(entry)
            remaining -= len(entry)
        handle.write(suffix)


def _deny_network(event: str, args: tuple[object, ...]) -> None:
    if event in {"socket.__new__", "socket.connect", "socket.getaddrinfo", "socket.gethostbyname",
                 "socket.gethostbyaddr", "socket.getnameinfo", "socket.sendto"}:
        raise PermissionError("Evidence parsing has no network access")


def _limits(max_file: int = 128 * 1024 * 1024, timeout: int = 180) -> None:
    """Apply OS resource ceilings where the host supports them.

    Windows uses the parent worker's bounded temporary copy and timeout. Linux/macOS
    additionally get kernel-enforced CPU, address-space, file-size and descriptor caps.
    """
    if os.name == "nt":
        return
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_CPU, (timeout + 60, timeout + 60))
        resource.setrlimit(resource.RLIMIT_AS, (768 * 1024 * 1024, 768 * 1024 * 1024))
        resource.setrlimit(resource.RLIMIT_FSIZE, (max_file, max_file))
        resource.setrlimit(resource.RLIMIT_NOFILE, (128, 128))
        process_limit = 32 + int(os.getenv("XEYE_PARSER_UID_TASKS", "0"))
        _, hard_limit = resource.getrlimit(resource.RLIMIT_NPROC)
        if hard_limit != resource.RLIM_INFINITY:
            process_limit = min(process_limit, hard_limit)
        resource.setrlimit(resource.RLIMIT_NPROC, (process_limit, process_limit))
    except (ImportError, OSError, ValueError):
        pass


def main() -> None:
    """Read a worker-owned request, extract and write a bounded result."""
    sys.addaudithook(_deny_network)
    if os.getenv("XEYE_PARSER_SECCOMP") == "1":
        linux_block_network()
    request = json.load(sys.stdin)
    options = request["settings"]
    options["root"] = Path(options["root"])
    settings = Settings(**options)
    _limits(max(settings.max_archive_bytes, settings.max_disk_file_bytes, 128 * 1024 * 1024),
            settings.parse_timeout)
    if os.getenv("XEYE_PARSER_LANDLOCK") == "1":
        inputs = tuple(Path(value) for value in (settings.yara_rules, settings.known_hashes) if value)
        tools = os.getenv("XEYE_PARSER_TSK_ROOT")
        tool_dirs = (Path(tools) / "usr/bin", Path(tools) / "usr/lib") if tools else ()
        linux_restrict_files(Path(request["input"]).parent, inputs, tool_dirs)
    from .parsers import extract_file
    from .parsers.base import Context

    context = Context(settings, Path(request["input"]).parent)
    reserve = min(settings.parse_timeout / 4, settings.ocr_timeout + 12)
    context.disk_deadline = request.get("disk_deadline", monotonic() + settings.parse_timeout - reserve)
    context.password = request.get("password")
    if request.get("progress"):
        progress = Path(request["progress"])

        def report(done: int, total: int) -> None:
            pending = progress.with_suffix(".tmp")
            try:
                pending.write_text(f"{done} {total}", encoding="ascii")
                os.replace(pending, progress)
            except OSError:
                pass

        context.progress = report
    try:
        artifacts, parser = extract_file(Path(request["input"]), request["filename"], context)
        if not artifacts:
            context.warn("no_artifacts_extracted")
    except EvidenceError as error:
        result = {"error": str(error), "retryable": False, "warnings": context.warnings}
    except RetryableError as error:
        result = {"error": str(error), "retryable": True, "warnings": context.warnings}
    except Exception as error:
        result = {"error": "parser_error:" + type(error).__name__, "retryable": False, "warnings": context.warnings}
    else:
        _write_findings(Path(request["output"]), artifacts, parser, context.warnings)
        return
    Path(request["output"]).write_bytes(_json_bytes(result))


if __name__ == "__main__":
    main()
