"""OS process limits for the disposable evidence parser."""

from __future__ import annotations

import ctypes as c
import errno
import os
import platform
import sys
from contextlib import contextmanager
from subprocess import Popen
from pathlib import Path
from typing import Iterator

MEMORY_LIMIT = 768 * 1024 * 1024


def linux_uid_tasks(proc: Path = Path('/proc'), uid: int | None = None) -> int:
    """Count existing real-UID threads before setting a per-UID process limit.

    RLIMIT_NPROC counts the user's existing threads, not just parser children.
    Keep the parser's extra allowance bounded without blocking OCR because
    unrelated processes already consume the first 32 slots.
    """
    if uid is None:
        if not hasattr(os, 'getuid'):
            return 0
        uid = os.getuid()
    total = 0
    try:
        entries = tuple(proc.iterdir())
    except OSError:
        return 0
    for entry in entries:
        if not entry.name.isdecimal():
            continue
        try:
            fields = dict(line.split(':', 1) for line in
                          (entry / 'status').read_text().splitlines() if ':' in line)
            if int(fields['Uid'].split()[0]) == uid:
                total += max(1, int(fields.get('Threads', '1').strip()))
        except (OSError, ValueError, KeyError, IndexError):
            continue
    return total


def linux_restrict_files(
    scratch: Path, local_inputs: tuple[Path, ...] = (), runtime_dirs: tuple[Path, ...] = (),
) -> None:
    """Limit a Linux parser to runtime reads and writes beneath its own scratch."""
    if sys.platform != "linux" or platform.machine() not in {"x86_64", "aarch64"}:
        raise OSError("Parser Landlock requires Linux x86_64 or aarch64")
    libc = c.CDLL(None, use_errno=True)
    libc.syscall.restype = c.c_long
    libc.prctl.argtypes = [c.c_int, c.c_ulong, c.c_ulong, c.c_ulong, c.c_ulong]
    create_ruleset, add_rule, restrict_self = 444, 445, 446
    abi = libc.syscall(create_ruleset, None, c.c_size_t(0), 1)
    if abi < 3:
        raise OSError("Parser Landlock requires filesystem ABI 3 or later")
    handled = c.c_uint64((1 << 15) - 1)
    rules = libc.syscall(create_ruleset, c.byref(handled), c.sizeof(handled), 0)
    if rules < 0:
        raise OSError(c.get_errno(), "Unable to create parser Landlock rules")

    class PathRule(c.Structure):
        _pack_ = 1
        _fields_ = [("access", c.c_uint64), ("parent", c.c_int32)]

    def allow(path: Path, access: int) -> None:
        if not path.exists():
            return
        fd = os.open(path.resolve(), os.O_PATH | os.O_CLOEXEC)
        try:
            rule = PathRule(access, fd)
            if libc.syscall(add_rule, rules, 1, c.byref(rule), 0):
                raise OSError(c.get_errno(), "Unable to add a parser Landlock rule")
        finally:
            os.close(fd)

    try:
        read_runtime = (1 << 0) | (1 << 2) | (1 << 3)
        for path in {Path("/usr"), Path("/lib"), Path("/lib64"), Path("/etc/fonts"),
                     Path(sys.prefix), Path(sys.base_prefix), Path(__file__).resolve().parent, *runtime_dirs}:
            if path.is_dir():
                allow(path, read_runtime)
        for path in ("/etc/ld.so.cache", "/etc/localtime", "/dev/urandom"):
            allow(Path(path), 1 << 2)
        allow(Path("/dev/null"), (1 << 1) | (1 << 2))
        for path in local_inputs:
            if path.is_file():
                allow(path, 1 << 2)
        scratch_access = sum(1 << bit for bit in (1, 2, 3, 4, 5, 7, 8, 13, 14))
        allow(scratch, scratch_access)
        if libc.prctl(38, 1, 0, 0, 0) or libc.syscall(restrict_self, rules, 0):
            raise OSError(c.get_errno(), "Unable to enable parser Landlock")
    finally:
        os.close(rules)


@contextmanager
def parser_job(process: Popen) -> Iterator[None]:
    """Limit and clean up the Windows parser process tree before sending input."""
    if os.name != "nt":
        yield
        return
    from ctypes import wintypes as w

    class Basic(c.Structure):
        _fields_ = [
            ("process_time", c.c_longlong), ("job_time", c.c_longlong),
            ("flags", w.DWORD), ("minimum_working_set", c.c_size_t),
            ("maximum_working_set", c.c_size_t), ("processes", w.DWORD),
            ("affinity", c.c_size_t), ("priority", w.DWORD), ("scheduling", w.DWORD),
        ]

    class Extended(c.Structure):
        _fields_ = [
            ("basic", Basic), ("io_counters", c.c_ulonglong * 6),
            ("process_memory", c.c_size_t), ("job_memory", c.c_size_t),
            ("peak_process_memory", c.c_size_t), ("peak_job_memory", c.c_size_t),
        ]

    kernel = c.WinDLL("kernel32", use_last_error=True)
    kernel.CreateJobObjectW.argtypes = [c.c_void_p, w.LPCWSTR]
    kernel.CreateJobObjectW.restype = w.HANDLE
    kernel.SetInformationJobObject.argtypes = [w.HANDLE, c.c_int, c.c_void_p, w.DWORD]
    kernel.OpenProcess.argtypes = [w.DWORD, w.BOOL, w.DWORD]
    kernel.OpenProcess.restype = w.HANDLE
    kernel.AssignProcessToJobObject.argtypes = [w.HANDLE, w.HANDLE]
    kernel.CloseHandle.argtypes = [w.HANDLE]

    job = kernel.CreateJobObjectW(None, None)
    if not job:
        raise c.WinError(c.get_last_error())
    try:
        limits = Extended()
        # Active-process limit, aggregate commit limit and kill-on-close.
        limits.basic.flags = 0x0008 | 0x0200 | 0x2000
        limits.basic.processes = 4
        limits.job_memory = MEMORY_LIMIT
        if not kernel.SetInformationJobObject(job, 9, c.byref(limits), c.sizeof(limits)):
            raise c.WinError(c.get_last_error())
        child = kernel.OpenProcess(0x0100 | 0x0001, False, process.pid)
        if not child:
            raise c.WinError(c.get_last_error())
        try:
            if not kernel.AssignProcessToJobObject(job, child):
                raise c.WinError(c.get_last_error())
        finally:
            kernel.CloseHandle(child)
        yield
    finally:
        kernel.CloseHandle(job)


def linux_block_network() -> None:
    """Install a kernel seccomp filter inherited by OCR child processes."""
    if sys.platform != "linux":
        raise OSError("Linux seccomp is unavailable on this platform")
    lib = c.CDLL("libseccomp.so.2")
    lib.seccomp_init.argtypes = [c.c_uint32]
    lib.seccomp_init.restype = c.c_void_p
    lib.seccomp_syscall_resolve_name.argtypes = [c.c_char_p]
    lib.seccomp_rule_add.argtypes = [c.c_void_p, c.c_uint32, c.c_int, c.c_uint]
    lib.seccomp_load.argtypes = [c.c_void_p]
    lib.seccomp_release.argtypes = [c.c_void_p]
    lib.seccomp_release.restype = None
    rules = lib.seccomp_init(0x7FFF0000)
    if not rules:
        raise OSError("Unable to initialize the parser seccomp filter")
    try:
        deny = 0x00050000 | errno.EPERM
        for name in (b"socket", b"socketpair", b"connect", b"bind", b"accept", b"accept4",
                     b"listen", b"sendto", b"sendmsg", b"sendmmsg", b"socketcall",
                     b"io_uring_setup", b"io_uring_enter", b"io_uring_register"):
            syscall = lib.seccomp_syscall_resolve_name(name)
            if syscall != -1 and lib.seccomp_rule_add(rules, deny, syscall, 0):
                raise OSError(f"Unable to restrict parser syscall {name.decode()}")
        if lib.seccomp_load(rules):
            raise OSError("Unable to load the parser seccomp filter")
    finally:
        lib.seccomp_release(rules)
