"""Linux-only safety checks in disposable child processes."""

import os
from pathlib import Path
import subprocess
import sys

import pytest


def test_uid_process_budget_counts_threads_and_handles_disappearing_processes(tmp_path):
    from xeye.parser_limits import linux_uid_tasks

    for name, contents in {
        '11': 'Uid:\t42 42 42 42\nThreads:\t48\n',
        '12': 'Uid:\t42 42 42 42\nThreads:\t2\n',
        '13': 'Uid:\t99 99 99 99\nThreads:\t80\n',
        '14': 'unreadable status representation',
    }.items():
        directory = tmp_path / name
        directory.mkdir()
        (directory / 'status').write_text(contents)
    (tmp_path / '15').mkdir()  # Process vanished before its status could be read.
    assert linux_uid_tasks(tmp_path, uid=42) == 50
    assert linux_uid_tasks(tmp_path / 'missing', uid=42) == 0


@pytest.mark.skipif(sys.platform != "linux", reason="Linux kernel isolation check")
def test_kernel_denies_network_and_neighbouring_file(tmp_path):
    outside = tmp_path / "outside.txt"
    outside.write_text("synthetic fixture", encoding="utf-8")
    scratch = tmp_path / "parser"
    scratch.mkdir()
    program = """
from pathlib import Path
import socket, sys
from xeye.parser_limits import linux_block_network, linux_restrict_files
outside, scratch = map(Path, sys.argv[1:])
linux_block_network()
linux_restrict_files(scratch)
for operation in (socket.socket, outside.read_bytes):
    try:
        operation()
    except PermissionError:
        pass
    else:
        raise AssertionError("A restricted operation was allowed")
(scratch / "output").write_text("ok")
"""
    root = Path(__file__).resolve().parents[1]
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(filter(None, (str(root), os.getenv("PYTHONPATH"))))}
    subprocess.run([sys.executable, "-B", "-c", program, str(outside), str(scratch)],
                   env=env, check=True, timeout=20, capture_output=True)
    assert (scratch / "output").read_text() == "ok"
