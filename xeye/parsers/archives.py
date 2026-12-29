"""Budgeted recursive ZIP and TAR processing through private working files."""

from __future__ import annotations

import bz2
import gzip
import lzma
import stat
import struct
import tarfile
import tempfile
import zipfile
from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from io import BufferedReader, RawIOBase
from pathlib import Path, PurePosixPath
from typing import BinaryIO

from ..models import Artifact, EvidenceError, InputFile
from ..vault import stream_hash
from .base import BaseParser, Context, LimitExceeded


def member_name(name: str) -> str:
    """Validate an archive name as a relative logical path on any host."""
    if ("\\" in name or ":" in name or "\0" in name or name.startswith("/")
            or any(part in ("", ".", "..") for part in name.rstrip("/").split("/"))
            or any(ord(char) < 32 or ord(char) == 127 for char in name)
            or len(name) > 1024):
        raise EvidenceError("unsafe_archive_path")
    return PurePosixPath(name).as_posix()


def guard_zip(path: Path, maximum_members: int) -> None:
    """Reject oversized central directories, split archives and ZIP64 upfront."""
    size = path.stat().st_size
    with path.open("rb") as stream:
        stream.seek(-min(size, 65_557), 2)
        tail = stream.read()
    marker = tail.rfind(b"PK\x05\x06")
    while marker >= 0:
        if len(tail) - marker >= 22:
            disk, start_disk, entries_disk, entries, directory_size, offset, comment = struct.unpack_from(
                "<4H2LH", tail, marker + 4,
            )
            if len(tail) - marker == 22 + comment:
                break
        marker = tail.rfind(b"PK\x05\x06", 0, marker)
    else:
        raise EvidenceError("corrupt_zip_directory")
    if disk or start_disk or entries_disk != entries or entries == 65535:
        raise EvidenceError("unsupported_split_or_zip64")
    if entries > maximum_members or directory_size > maximum_members * 16_384:
        raise LimitExceeded("archive_member_limit")
    if directory_size + offset > size - (len(tail) - marker):
        raise EvidenceError("corrupt_zip_directory")


def check_zip_entries(package: zipfile.ZipFile, context: Context, *, office: bool = False) -> None:
    """Check declared sizes before invoking a ZIP consumer."""
    entries = package.infolist()
    if len(entries) > context.settings.max_members:
        raise LimitExceeded("archive_member_limit")
    if sum(entry.file_size for entry in entries) > context.settings.max_archive_bytes:
        raise LimitExceeded("archive_size_limit")
    for entry in entries:
        if entry.file_size > context.settings.max_ratio * max(entry.compress_size, 1):
            raise LimitExceeded("archive_ratio_limit")
        if office:
            member_name(entry.orig_filename)
            if stat.S_ISLNK(entry.external_attr >> 16) or entry.flag_bits & 1:
                raise EvidenceError("unsafe_office_member")


class RecursiveArchiveHandler(BaseParser):
    """Materialize single allowed regular members under random scratch names."""

    def _visit(
        self, source: InputFile, context: Context, output: list[Artifact], name: str, size: int | None,
        opener: Callable[[], BinaryIO], seen: set[str],
    ) -> None:
        from . import extract_file

        context.members += 1
        if context.members > context.settings.max_members:
            raise LimitExceeded("archive_member_limit")
        try:
            logical = member_name(name)
            if logical in seen:
                raise EvidenceError("duplicate_archive_path")
            seen.add(logical)
        except EvidenceError as error:
            context.warn(str(error))
            return
        remaining = context.settings.max_archive_bytes - context.expanded
        maximum = min(remaining, context.settings.max_disk_file_bytes)
        if size is not None and size > maximum:
            raise LimitExceeded("archive_size_limit")
        with tempfile.TemporaryDirectory(dir=context.scratch) as temporary:
            child = Path(temporary) / "member"
            try:
                with opener() as stream, child.open("xb") as target:
                    try:
                        digest = stream_hash(stream, target, maximum if size is None else size)
                    except EvidenceError as error:
                        raise LimitExceeded("archive_size_limit") from error
                    finally:
                        context.expanded += target.tell()
                if size is not None and digest.byte_count != size:
                    raise EvidenceError("archive_member_size_mismatch")
                artifact_list, _ = extract_file(
                    child, PurePosixPath(logical).name, context,
                    (*source.members, {"path": logical, "sha256": digest.sha256, "md5": digest.md5,
                                       "archive_member": True}),
                )
                output.extend(artifact_list)
            except LimitExceeded:
                raise
            except (EvidenceError, OSError, ValueError, RuntimeError, zipfile.BadZipFile) as error:
                code = str(error) if isinstance(error, EvidenceError) else type(error).__name__
                context.warn("archive_member_skipped:" + code)

    def _check_depth(self, source: InputFile, context: Context) -> None:
        if sum(member.get("archive_member", True) for member in source.members) >= context.settings.max_depth:
            raise LimitExceeded("archive_depth_limit")

    @staticmethod
    def _locked(source: InputFile, context: Context, output: list[Artifact], member: str = "") -> None:
        if any(item.type == "encrypted_archive" and item.location["container"] == list(source.members)
               for item in output):
            return
        import hashlib

        sha1 = hashlib.sha1(usedforsecurity=False)

        class HashWriter:
            def write(self, data):
                return sha1.update(data)

        with source.path.open("rb") as stream:
            hashes = stream_hash(stream, HashWriter())
        path = " -> ".join([context.root_name or source.name, *(entry["path"] for entry in source.members)])
        context.warn("encrypted_archive_needs_password:" + path)
        context.add(output, Artifact(
            "encrypted_archive", "Encrypted archive needs password", hashes.sha256,
            source.location(path=path, encrypted_member=member, sha256=hashes.sha256, md5=hashes.md5,
                            sha1=sha1.hexdigest()),
            "archive/password-v1", 1.0,
        ))

    @staticmethod
    def _limit(context: Context, output: list[Artifact], error: LimitExceeded) -> None:
        if not output:
            raise error
        context.warn(str(error))


class ZipParser(RecursiveArchiveHandler):
    """Read ZIP members without extracting paths, symlinks or encrypted data."""

    method = "zip-v1"

    def can_parse(self, source: InputFile) -> bool:
        return source.mime == "zip" and Path(source.name).suffix.lower() != ".docx"

    def parse(self, source: InputFile, context: Context) -> list[Artifact]:
        self._check_depth(source, context)
        guard_zip(source.path, context.settings.max_members)
        output: list[Artifact] = []
        seen: set[str] = set()
        limited = None
        try:
            with ExitStack() as stack:
                package = stack.enter_context(zipfile.ZipFile(source.path))
                if len(package.infolist()) > context.settings.max_members:
                    raise LimitExceeded("archive_member_limit")
                if any(entry.compress_type == 99 for entry in package.infolist()) and context.password:
                    try:
                        import pyzipper
                    except ImportError:
                        context.warn("zip_aes_dependency_unavailable")
                    else:
                        package = stack.enter_context(pyzipper.AESZipFile(source.path))
                for entry in package.infolist():
                    if entry.is_dir():
                        continue
                    mode = stat.S_IFMT(entry.external_attr >> 16)
                    if mode not in {0, stat.S_IFREG}:
                        context.warn("unsafe_zip_member")
                        continue
                    encrypted = bool(entry.flag_bits & 1)
                    if encrypted and not context.password:
                        self._locked(source, context, output, entry.orig_filename)
                        continue
                    def open_member() -> BinaryIO:
                        try:
                            return package.open(entry, pwd=context.password.encode() if encrypted else None)
                        except (RuntimeError, NotImplementedError):
                            if encrypted:
                                self._locked(source, context, output, entry.orig_filename)
                            raise EvidenceError("zip_member_open_failed") from None

                    try:
                        if entry.file_size > context.settings.max_ratio * max(entry.compress_size, 1):
                            raise LimitExceeded("archive_ratio_limit")
                        self._visit(source, context, output, entry.orig_filename, entry.file_size, open_member, seen)
                    except LimitExceeded as error:
                        limited = error
                        context.warn(f"{error}:{entry.orig_filename}")
                        if str(error) in {"archive_member_limit", "artifact_limit", "record_limit"}:
                            break
                if limited is not None:
                    self._limit(context, output, limited)
        except LimitExceeded as error:
            self._limit(context, output, error)
        except zipfile.BadZipFile as error:
            raise EvidenceError("corrupt_zip") from error
        return output


@contextmanager
def _tar_source(source: InputFile, context: Context) -> Iterator[Path]:
    if source.mime == "tar":
        yield source.path
        return
    context.members += 1
    if context.members > context.settings.max_members:
        raise LimitExceeded("archive_member_limit")
    with tempfile.TemporaryDirectory(dir=context.scratch) as temporary:
        inflated = Path(temporary) / "tar"
        remaining = context.settings.max_archive_bytes - context.expanded
        size = min(remaining, source.path.stat().st_size * context.settings.max_ratio)
        try:
            opener = {"gzip": gzip.open, "bzip2": bz2.open, "xz": lzma.open}[source.mime]
            with opener(source.path, "rb") as stream, inflated.open("xb") as target:
                try:
                    stream_hash(stream, target, maximum=size)
                finally:
                    context.expanded += target.tell()
        except EvidenceError as error:
            raise LimitExceeded("archive_gzip_size_or_ratio_limit") from error
        except (OSError, EOFError, lzma.LZMAError) as error:
            raise EvidenceError("corrupt_compressed_stream") from error
        yield inflated


class TarParser(RecursiveArchiveHandler):
    """Read plain and gzip-compressed TAR regular members."""

    method = "tar-v1"

    def can_parse(self, source: InputFile) -> bool:
        return source.mime in {"tar", "gzip", "bzip2", "xz"}

    def parse(self, source: InputFile, context: Context) -> list[Artifact]:
        self._check_depth(source, context)
        output: list[Artifact] = []
        seen: set[str] = set()
        try:
            with _tar_source(source, context) as path:
                if source.mime != "tar":
                    suffix = Path(source.name).suffix.lower()
                    name = Path(source.name).stem if suffix in {".gz", ".bz2", ".xz"} else source.name + ".inflated"
                    if suffix in {".tgz", ".tbz", ".tbz2", ".txz"}:
                        name = Path(source.name).stem + ".tar"
                    if tarfile.is_tarfile(path) and not name.lower().endswith(".tar"):
                        name += ".tar"
                    from . import extract_file
                    output.extend(extract_file(path, name, context,
                                               (*source.members, {"path": name, "archive_member": True}))[0])
                    return output
                self._extract_tar(source, context, output, seen, path)
        except LimitExceeded as error:
            self._limit(context, output, error)
        except (tarfile.TarError, EOFError) as error:
            raise EvidenceError("corrupt_tar") from error
        return output

    def _extract_tar(self, source, context, output, seen, path):
        with tarfile.open(path, "r:") as package:
            for index, entry in enumerate(package):
                if index >= context.settings.max_members:
                    raise LimitExceeded("archive_member_limit")
                if entry.isdir():
                    continue
                if not entry.isfile() or entry.issparse():
                    context.warn("non_regular_tar_member")
                    continue

                def open_member() -> BinaryIO:
                    stream = package.extractfile(entry)
                    if stream is None:
                        raise EvidenceError("missing_tar_member")
                    return stream

                self._visit(source, context, output, entry.name, entry.size, open_member, seen)


class RarParser(RecursiveArchiveHandler):
    method = "rar-v1"

    def can_parse(self, source: InputFile) -> bool:
        return source.mime == "rar"

    def parse(self, source: InputFile, context: Context) -> list[Artifact]:
        self._check_depth(source, context)
        output: list[Artifact] = []
        try:
            import rarfile
        except ImportError:
            context.warn("rar_dependency_unavailable")
            return output
        seen: set[str] = set()
        encrypted = False
        try:
            with rarfile.RarFile(source.path, errors="strict") as package:
                encrypted = package.needs_password()
                if encrypted and context.password:
                    package.setpassword(context.password)
                entries = package.infolist()
                if len(entries) > context.settings.max_members:
                    raise LimitExceeded("archive_member_limit")
                if encrypted and not context.password:
                    self._locked(source, context, output)
                for entry in entries:
                    if not entry.is_file() or entry.file_redir or (entry.needs_password() and not context.password):
                        continue
                    if entry.file_size > context.settings.max_ratio * max(entry.compress_size, 1):
                        raise LimitExceeded("archive_ratio_limit")
                    self._visit(source, context, output, entry.filename, entry.file_size,
                                lambda: package.open(entry, pwd=context.password), seen)
        except LimitExceeded as error:
            self._limit(context, output, error)
        except (rarfile.PasswordRequired, rarfile.RarWrongPassword):
            self._locked(source, context, output)
        except rarfile.RarCannotExec:
            context.warn("rar_backend_unavailable")
            if encrypted:
                self._locked(source, context, output)
        except rarfile.Error:
            context.warn("rar_read_failed")
            if encrypted:
                self._locked(source, context, output)
        return output


class SevenZipParser(RecursiveArchiveHandler):
    method = "7z-v1"

    def can_parse(self, source: InputFile) -> bool:
        return source.mime == "7z"

    def parse(self, source: InputFile, context: Context) -> list[Artifact]:
        self._check_depth(source, context)
        output: list[Artifact] = []
        seen: set[str] = set()
        try:
            import py7zr
            from py7zr.io import Py7zIO, WriterFactory
        except ImportError:
            context.warn("7z_dependency_unavailable")
            return output

        with tempfile.TemporaryDirectory(dir=context.scratch) as scratch:
            class Product(Py7zIO):
                def __init__(self, path: Path, declared: int) -> None:
                    self.path = path
                    self.declared = declared
                    self.length = 0
                    self.stream = path.open("x+b")

                def write(self, data):
                    end = self.stream.tell() + len(data)
                    if end > self.declared:
                        raise LimitExceeded("archive_size_limit")
                    self.length = max(self.length, end)
                    return self.stream.write(data)

                def read(self, size=None):
                    return self.stream.read(size if size is not None else -1)

                def seek(self, offset, whence=0):
                    return self.stream.seek(offset, whence)

                def flush(self):
                    self.stream.flush()

                def size(self):
                    return self.length

            class Factory(WriterFactory):
                def __init__(self, sizes):
                    self.sizes = sizes
                    self.files = {}

                def create(self, filename):
                    if filename not in self.sizes or filename in self.files:
                        raise EvidenceError("unexpected_7z_member")
                    product = Product(Path(scratch) / str(len(self.files)), self.sizes[filename])
                    self.files[filename] = product
                    return product

            try:
                with py7zr.SevenZipFile(source.path, password=context.password) as package:
                    if package.needs_password() and not context.password:
                        self._locked(source, context, output)
                        return output
                    entries = package.list()
                    if len(entries) > context.settings.max_members - context.members:
                        raise LimitExceeded("archive_member_limit")
                    sizes = {}
                    for entry in entries:
                        if entry.is_file and not entry.is_symlink:
                            name = member_name(entry.filename)
                            if name in sizes or name != entry.filename:
                                raise EvidenceError("duplicate_or_noncanonical_7z_path")
                            sizes[name] = entry.uncompressed
                    total = sum(sizes.values())
                    if total > context.settings.max_archive_bytes - context.expanded:
                        raise LimitExceeded("archive_size_limit")
                    if total > source.path.stat().st_size * context.settings.max_ratio:
                        raise LimitExceeded("archive_ratio_limit")
                    factory = Factory(sizes)
                    try:
                        if sizes:
                            package.extract(targets=list(sizes), factory=factory)
                        for name, product in factory.files.items():
                            if product.size() != sizes[name]:
                                context.warn("archive_member_size_mismatch")
                                continue
                            product.flush()
                            self._visit(source, context, output, name, sizes[name],
                                        lambda: product.path.open("rb"), seen)
                    finally:
                        for product in factory.files.values():
                            product.stream.close()
            except LimitExceeded as error:
                self._limit(context, output, error)
            except py7zr.exceptions.PasswordRequired:
                self._locked(source, context, output)
            except (py7zr.exceptions.ArchiveError, lzma.LZMAError, EOFError, OSError, ValueError):
                if context.password:
                    self._locked(source, context, output)
                else:
                    context.warn("7z_read_failed")
        return output


class _Blocks(RawIOBase):
    def __init__(self, blocks):
        self.blocks = iter(blocks)
        self.pending = memoryview(b"")

    def readable(self):
        return True

    def readinto(self, buffer):
        if not self.pending:
            self.pending = memoryview(next(self.blocks, b""))
        count = min(len(buffer), len(self.pending))
        buffer[:count] = self.pending[:count]
        self.pending = self.pending[count:]
        return count


class LibarchiveParser(RecursiveArchiveHandler):
    method = "libarchive-v1"

    def can_parse(self, source: InputFile) -> bool:
        return source.mime in {"application/x-cpio", "application/x-archive", "application/vnd.ms-cab-compressed"}

    def parse(self, source: InputFile, context: Context) -> list[Artifact]:
        self._check_depth(source, context)
        output: list[Artifact] = []
        try:
            import libarchive
        except (ImportError, OSError, AttributeError, TypeError):
            # libarchive-c can pass None to ctypes when no native DLL is found.
            context.warn("libarchive_dependency_unavailable")
            return output
        seen: set[str] = set()
        try:
            with libarchive.file_reader(str(source.path)) as package:
                for index, entry in enumerate(package):
                    if index >= context.settings.max_members:
                        raise LimitExceeded("archive_member_limit")
                    if entry.isreg and not entry.linkpath:
                        self._visit(source, context, output, entry.pathname, entry.size,
                                    lambda: BufferedReader(_Blocks(entry.get_blocks())), seen)
        except LimitExceeded as error:
            self._limit(context, output, error)
        except libarchive.ArchiveError:
            context.warn("libarchive_read_failed")
        return output
