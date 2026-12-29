"""Bounded structural extraction from Windows user-mode minidumps."""

from __future__ import annotations

import struct
from datetime import datetime, timezone
from pathlib import Path
from typing import BinaryIO

from ..models import Artifact, EvidenceError, InputFile
from .base import BaseParser, Context, LimitExceeded

HEADER = struct.Struct("<4sIIIIIQ")
DIRECTORY = struct.Struct("<III")
MINIDUMP_VERSION = 0xA793
STREAMS = (15, 7, 6, 16, 4, 3)
ARCHITECTURES = {0: "x86", 5: "ARM", 9: "x64", 12: "ARM64"}
RECORD_BUDGETS = {3: 512, 4: 512, 16: 8192}
REVIEW_REGION_LIMIT = 128


class DumpReader:
    def __init__(self, stream: BinaryIO, size: int, source: InputFile, context: Context):
        self.stream = stream
        self.size = size
        self.source = source
        self.context = context
        self.output: list[Artifact] = []

    def read(self, offset: int, size: int) -> bytes:
        if offset < 0 or size < 0 or offset + size > self.size:
            raise EvidenceError("memory_dump_out_of_bounds")
        self.stream.seek(offset)
        data = self.stream.read(size)
        if len(data) != size:
            raise EvidenceError("memory_dump_out_of_bounds")
        return data

    def add(self, category: str, text: str, offset: int, stream_type: int, **position) -> None:
        if self.context.records >= self.context.settings.max_records:
            raise LimitExceeded("record_limit")
        location = self.source.location(format="windows_minidump", stream_type=stream_type,
                                        byte_offset=offset, **position)
        self.context.add(self.output, Artifact(category, text, text, location, MinidumpParser.method,
                                               1.0, pii=category == "memory_module"))
        self.context.records += 1

    def list_offsets(self, offset: int, size: int, stream_type: int, *, header: int, item: int, count: int):
        if count * item > size - header:
            raise EvidenceError("memory_dump_invalid_stream_size")
        limit = RECORD_BUDGETS[stream_type]
        if count > limit:
            self.context.warn(f"memory_dump_stream_limit:{stream_type}:{count - limit}_records_omitted")
        for index in range(min(count, limit)):
            try:
                self.context.check_disk_time()
            except LimitExceeded as error:
                raise LimitExceeded("memory_dump_time_limit") from error
            yield offset + header + item * index

    def module_name(self, offset: int) -> str:
        if not offset:
            return "[name unavailable]"
        length, = struct.unpack("<I", self.read(offset, 4))
        if length % 2 or offset + 4 + length > self.size:
            raise EvidenceError("memory_dump_invalid_module_name")
        data = self.read(offset + 4, min(length, 2048))
        name = "".join(char if char.isprintable() else "�" for char in data.decode("utf-16-le", errors="replace"))
        return (name + ("…" if len(data) < length else "")) or "[name unavailable]"

    def consume(self, stream_type: int, offset: int, size: int) -> None:
        minimum = {3: 4, 4: 4, 6: 168, 7: 56, 15: 12, 16: 16}[stream_type]
        if size < minimum:
            raise EvidenceError("memory_dump_invalid_stream_size")
        if stream_type == 15:
            info_size, flags, pid = struct.unpack("<III", self.read(offset, 12))
            if not 12 <= info_size <= size:
                raise EvidenceError("memory_dump_invalid_stream_size")
            if flags & 1:
                self.add("memory_process", f"Captured Windows process · PID {pid}", offset, stream_type, pid=pid)
        elif stream_type == 7:
            arch = struct.unpack("<H", self.read(offset, 2))[0]
            major, minor, build = struct.unpack("<III", self.read(offset + 8, 12))
            text = f"Windows {major}.{minor} build {build} · {ARCHITECTURES.get(arch, f'architecture {arch}')}"
            self.add("memory_system", text, offset, stream_type)
        elif stream_type == 6:
            tid = struct.unpack("<I", self.read(offset, 4))[0]
            code = struct.unpack("<I", self.read(offset + 8, 4))[0]
            address = struct.unpack("<Q", self.read(offset + 24, 8))[0]
            self.add("memory_exception", f"Exception 0x{code:08X} · thread {tid} · address 0x{address:X}",
                     offset, stream_type, thread_id=tid, virtual_address=f"0x{address:X}")
        elif stream_type == 16:
            self.regions(offset, size)
        else:
            count, = struct.unpack("<I", self.read(offset, 4))
            for entry in self.list_offsets(offset, size, stream_type, header=4,
                                           item=48 if stream_type == 3 else 108, count=count):
                if stream_type == 3:
                    tid, suspend, _, priority = struct.unpack("<IIII", self.read(entry, 16))
                    self.add("memory_thread", f"Thread {tid} · suspend count {suspend} · priority {priority}",
                             entry, stream_type, thread_id=tid)
                else:
                    base, image_size, _, _, name_offset = struct.unpack("<QIIII", self.read(entry, 24))
                    try:
                        name = self.module_name(name_offset)
                    except EvidenceError:
                        self.context.warn("memory_dump_invalid_module_name")
                        name = "[name unavailable]"
                    self.add("memory_module", f"Loaded module {name} · base 0x{base:X} · {image_size:,} bytes",
                             entry, stream_type, virtual_address=f"0x{base:X}", name_offset=name_offset)

    def regions(self, offset: int, size: int) -> None:
        header, item, count = struct.unpack("<IIQ", self.read(offset, 16))
        if not 16 <= header <= size or item < 48:
            raise EvidenceError("memory_dump_invalid_stream_size")
        review_count = 0
        for entry in self.list_offsets(offset, size, 16, header=header, item=item, count=count):
            base, _, _, length, state, protection, kind = struct.unpack("<QQI4xQIII4x", self.read(entry, 48))
            if state != 0x1000 or kind != 0x20000 or protection & 0xFF not in (0x40, 0x80):
                continue
            if review_count < REVIEW_REGION_LIMIT:
                self.add("memory_region", f"Review candidate · private memory with writable and executable protection "
                         f"· base 0x{base:X} · {length:,} bytes · protection 0x{protection:X}",
                         entry, 16, virtual_address=f"0x{base:X}")
            review_count += 1
        if review_count > REVIEW_REGION_LIMIT:
            self.context.warn("memory_dump_review_region_limit")
        self.add("memory_map", f"Memory region metadata · examined {min(count, RECORD_BUDGETS[16]):,} of "
                 f"{count:,} entries · {review_count:,} private writable/executable review candidates",
                 offset, 16)


class MinidumpParser(BaseParser):
    method = "windows-minidump-v1"
    priority = 110

    def can_parse(self, source: InputFile) -> bool:
        return source.mime == "windows-minidump" or Path(source.name).suffix.lower() in {".dmp", ".mdmp"}

    def parse(self, source: InputFile, context: Context) -> list[Artifact]:
        if source.members:
            context.warn("embedded_memory_dump_skipped:upload_as_separate_evidence")
            return []
        if source.mime != "windows-minidump":
            raise EvidenceError("memory_dump_unsupported:expected_windows_user_mode_minidump")
        with source.path.open("rb") as stream:
            reader = DumpReader(stream, source.path.stat().st_size, source, context)
            _, version, count, directory, _, stamp, flags = HEADER.unpack(reader.read(0, HEADER.size))
            if version & 0xFFFF != MINIDUMP_VERSION or not 0 < count <= 1024 or directory < HEADER.size:
                raise EvidenceError("memory_dump_invalid_header")
            raw_directory = reader.read(directory, DIRECTORY.size * count)
            recognized = {}
            seen = set()
            for stream_type, size, offset in DIRECTORY.iter_unpack(raw_directory):
                if stream_type not in STREAMS:
                    continue
                overlaps_directory = offset < directory + len(raw_directory) and offset + size > directory
                if stream_type in seen or offset < HEADER.size or overlaps_directory or offset + size > reader.size:
                    context.warn(f"memory_dump_invalid_or_duplicate_stream:{stream_type}")
                    recognized.pop(stream_type, None)
                else:
                    recognized[stream_type] = (offset, size)
                seen.add(stream_type)
            text = f"Windows user-mode minidump · {count} directory streams · capture flags 0x{flags:X}"
            if stamp:
                text += " · recorded dump creation " + datetime.fromtimestamp(stamp, timezone.utc).isoformat()
            try:
                reader.add("memory_dump", text, 0, 0)
                for stream_type in STREAMS:
                    if stream_type not in recognized:
                        continue
                    try:
                        reader.consume(stream_type, *recognized[stream_type])
                    except LimitExceeded:
                        raise
                    except EvidenceError as error:
                        context.warn(f"{error}:{stream_type}")
            except LimitExceeded as error:
                context.warn("memory_dump_partial:" + str(error))
            if len(reader.output) == 1:
                context.warn("memory_dump_no_structured_findings")
            return reader.output
