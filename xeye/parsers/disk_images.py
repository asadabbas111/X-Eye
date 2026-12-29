"""Read-only Sleuth Kit ingestion and best-effort contiguous carving."""

from __future__ import annotations

import re
import shutil
import struct
import subprocess
import tempfile
import zipfile
from bisect import bisect_right
from contextlib import ExitStack, contextmanager
from pathlib import Path

from ..models import Artifact, EvidenceError, InputFile
from .base import BaseParser, Context, LimitExceeded

CHUNK = 1024 * 1024
CARVE_LIMIT = 16 * CHUNK
HEADERS = {
    "jpg": (b"\xff\xd8\xff", b"\xff\xd9"),
    "png": (b"\x89PNG\r\n\x1a\n", b"IEND\xaeB`\x82"),
    "pdf": (b"%PDF-", b"%%EOF"),
    "zip": (b"PK\x03\x04", b"PK\x05\x06"),
}
MAGIC = re.compile(b"|".join(re.escape(header) for header, _ in HEADERS.values()))


class _FreeRanges:
    """Store free ranges on disk for bounded-memory allocation checks."""

    record = struct.Struct("<QQ")

    def __init__(self, stream):
        self.stream = stream
        self.count = 0

    def append(self, start: int, length: int) -> None:
        self.stream.write(self.record.pack(start, start + length))
        self.count += 1

    def covers(self, start: int, length: int) -> bool:
        low, high = 0, self.count
        while low < high:
            middle = (low + high) // 2
            self.stream.seek(middle * self.record.size)
            first, end = self.record.unpack(self.stream.read(self.record.size))
            if start < first:
                high = middle
            elif start >= end:
                low = middle + 1
            else:
                return start + length <= end
        return False

    def __iter__(self):
        self.stream.seek(0)
        while data := self.stream.read(self.record.size):
            first, end = self.record.unpack(data)
            yield first, end - first


def _suffix(path: str) -> str:
    return Path(path).suffix.lower()


def segment_number(first: str, other: str) -> int | None:
    """Map same-stem segment names to a one-based position."""
    start, candidate = Path(first), Path(other)
    if start.stem.casefold() != candidate.stem.casefold():
        return None
    initial = _suffix(first)
    suffix = _suffix(other)
    pattern = {".001": r"\.(\d{3})", ".e01": r"\.e(\d{2})", ".ex01": r"\.ex(\d{2})"}.get(initial)
    match = re.fullmatch(pattern, suffix) if pattern else None
    return int(match[1]) if match else None


def segment_paths(path: Path) -> list[Path]:
    numbered = sorted((number, item) for item in path.parent.iterdir()
                      if (number := segment_number(path.name, item.name)) is not None and item.is_file())
    if not numbered:
        return [path]
    if [number for number, _ in numbered] != list(range(1, len(numbered) + 1)):
        raise EvidenceError("disk_image_missing_or_duplicate_segment")
    return [item for _, item in numbered]


@contextmanager
def _open_image(tsk, source: InputFile, context: Context, paths: list[Path]):
    if source.mime != "ewf" and len(paths) == 1 and _suffix(source.name) != ".001" and not context.progress:
        image = tsk.Img_Info(str(paths[0]))
        try:
            yield image
        finally:
            image.close()
        return

    with ExitStack() as stack:
        if source.mime == "ewf" or _suffix(source.name) in {".e01", ".ex01"}:
            try:
                import pyewf
            except ImportError as error:
                raise EvidenceError("ewf_dependency_unavailable") from error
            handle = pyewf.handle()
            handle.open([str(path) for path in paths])
            stack.callback(handle.close)
            size = handle.get_media_size()

            def read(offset, amount):
                handle.seek(offset)
                return handle.read(amount)
        else:
            files = [stack.enter_context(path.open("rb")) for path in paths]
            boundaries = [0]
            for path in paths:
                boundaries.append(boundaries[-1] + path.stat().st_size)
            size = boundaries[-1]

            def read(offset, amount):
                chunks = []
                while amount and offset < size:
                    index = bisect_right(boundaries, offset) - 1
                    count = min(amount, boundaries[index + 1] - offset)
                    stream = files[index]
                    stream.seek(offset - boundaries[index])
                    data = stream.read(count)
                    if len(data) != count:
                        raise OSError("short disk segment read")
                    chunks.append(data)
                    amount -= count
                    offset += count
                return b"".join(chunks)

        class ExternalImage(tsk.Img_Info):
            def __init__(self):
                self.processed = 0
                self.reported = 0
                super().__init__(url="", type=tsk.TSK_IMG_TYPE_EXTERNAL)

            def close(self):
                pass

            def get_size(self):
                return size

            def read(self, offset, amount):
                data = read(offset, amount)
                self.processed += len(data)
                if context.progress and self.processed - self.reported >= CHUNK:
                    self.reported = self.processed
                    context.progress(self.processed, size)
                return data

        image = ExternalImage()
        try:
            yield image
        finally:
            if context.progress and image.processed:
                context.progress(image.processed, size)


class EwfContinuationParser(BaseParser):
    method = "ewf-segment-v1"
    priority = 110

    def can_parse(self, source: InputFile) -> bool:
        suffix = _suffix(source.name)
        return source.mime == "ewf" and bool(re.fullmatch(r"\.ex?\d{2}", suffix)) and not suffix.endswith("01")

    def parse(self, source: InputFile, context: Context) -> list[Artifact]:
        first = Path(source.name).with_suffix(".ex01" if _suffix(source.name).startswith(".ex") else ".e01").name
        output: list[Artifact] = []
        context.add(output, Artifact("disk_image_segment", first, first, source.location(segment=source.name),
                                     self.method, 1.0))
        return output


class DiskImageParser(BaseParser):
    method = "disk-image-v1"
    priority = 100

    def can_parse(self, source: InputFile) -> bool:
        return source.mime == "ewf" or _suffix(source.name) in {".dd", ".img", ".raw", ".001", ".e01", ".ex01"}

    def parse(self, source: InputFile, context: Context) -> list[Artifact]:
        if source.members:
            context.warn("embedded_disk_image_skipped")
            return []
        try:
            import pytsk3 as tsk
        except ImportError as error:
            raise EvidenceError("disk_image_pytsk3_unavailable") from error
        output: list[Artifact] = []
        paths = segment_paths(source.path)
        try:
            with _open_image(tsk, source, context, paths) as image:
                sector_size = 512
                try:
                    volume = tsk.Volume_Info(image)
                except (OSError, RuntimeError):
                    partitions = [(0, 0, image.get_size(), "Whole image", "filesystem")]
                else:
                    sector_size = volume.info.block_size
                    partitions = [
                        (part.addr, part.start * sector_size, part.len * sector_size,
                         part.desc.decode("utf-8", "replace"),
                         "filesystem" if part.flags & tsk.TSK_VS_PART_FLAG_ALLOC else
                         "unallocated" if part.flags & tsk.TSK_VS_PART_FLAG_UNALLOC else "metadata")
                        for part in volume
                    ]
                    if not any(partition[-1] == "filesystem" for partition in partitions):
                        try:
                            tsk.FS_Info(image, offset=0)
                        except (OSError, RuntimeError):
                            pass
                        else:
                            partitions = [(0, 0, image.get_size(), "Whole image", "filesystem")]
                for index, offset, size, description, allocation in partitions:
                    context.check_disk_time()
                    origin = {"image": source.name, "partition": index, "partition_offset": offset,
                              "partition_size": size, "partition_description": description,
                              "partition_allocation": allocation}
                    context.add(output, Artifact("disk_partition", description, description, dict(origin), self.method, 1.0))
                    if allocation == "metadata":
                        continue
                    if allocation == "unallocated":
                        self._carve(image, [(offset, size)], context, output, origin)
                        continue
                    try:
                        fs = tsk.FS_Info(image, offset=offset)
                    except (OSError, RuntimeError):
                        context.warn(f"disk_unsupported_or_corrupt_filesystem:{index}:{offset}")
                        continue
                    origin["filesystem"] = str(fs.info.ftype)
                    context.add(output, Artifact("disk_filesystem", origin["filesystem"], origin["filesystem"],
                                                 dict(origin), self.method, 1.0))
                    with tempfile.TemporaryFile(dir=context.scratch) as allocation:
                        ranges = _FreeRanges(allocation)
                        try:
                            verified = self._unallocated(paths, fs, sector_size, origin, context, ranges)
                        except OSError as error:
                            verified = False
                            context.warn(f"disk_carving_allocation_walk_failed:{error.errno}")
                        self._walk(tsk, fs, context, output, origin, ranges if verified else None)
                        self._carve(image, ranges, context, output, origin)
        except LimitExceeded as error:
            context.warn(str(error))
        except (OSError, RuntimeError) as error:
            if not output:
                raise EvidenceError("disk_image_open_failed") from error
            context.warn("disk_image_read_failed")
        return output

    def _walk(self, tsk, fs, context, output, origin, free):
        pending = [(fs.info.root_inum, "")]
        directories = set()
        encountered = set()
        searched_orphans = False
        while pending:
            context.check_disk_time()
            inode, prefix = pending.pop()
            if inode in directories:
                continue
            directories.add(inode)
            try:
                for entry in fs.open_dir(inode=inode):
                    context.check_disk_time()
                    info = entry.info
                    name = info.name.name
                    meta = info.meta
                    if name in {b".", b".."} or meta is None:
                        continue
                    path = prefix + "/" + name.decode("utf-8", "replace")
                    if meta.type in {tsk.TSK_FS_META_TYPE_DIR, tsk.TSK_FS_META_TYPE_VIRT_DIR}:
                        pending.append((meta.addr, path))
                    elif meta.type == tsk.TSK_FS_META_TYPE_REG:
                        encountered.add(meta.addr)
                        deleted = bool(meta.flags & tsk.TSK_FS_META_FLAG_UNALLOC)
                        if info.name.flags & tsk.TSK_FS_NAME_FLAG_UNALLOC and not deleted:
                            context.warn(f"disk_deleted_name_reused_inode:{meta.addr}")
                            continue
                        self._file(tsk, fs, entry, path, deleted, context, output, origin, free)
                if prefix == "/$OrphanFiles":
                    searched_orphans = True
            except (OSError, RuntimeError, AttributeError):
                context.warn(f"disk_directory_read_failed:{inode}")
        if searched_orphans:
            return
        for inode in range(fs.info.first_inum, fs.info.last_inum + 1):
            context.check_disk_time()
            if inode in encountered or inode in directories:
                continue
            try:
                entry = fs.open_meta(inode=inode)
                meta = entry.info.meta
                if (meta and meta.type == tsk.TSK_FS_META_TYPE_REG and meta.size > 0
                        and meta.flags & tsk.TSK_FS_META_FLAG_UNALLOC and meta.flags & tsk.TSK_FS_META_FLAG_USED):
                    self._file(tsk, fs, entry, f"/$OrphanFiles/inode-{inode}", True, context, output, origin, free)
            except (OSError, RuntimeError):
                continue

    def _file(self, tsk, fs, entry, path, deleted, context, output, origin, free):
        meta = entry.info.meta
        try:
            streams = [attribute for attribute in entry if attribute.info.type == tsk.TSK_FS_ATTR_TYPE_NTFS_DATA]
            if not streams:
                default = next((attribute for attribute in entry
                                if attribute.info.type == tsk.TSK_FS_ATTR_TYPE_DEFAULT), None)
                streams = [default]
            for attribute in streams:
                info = attribute.info if attribute is not None else None
                name = info.name.decode("utf-8", "replace") if info and info.name else ""
                size = info.size if info else meta.size
                if deleted and not size:
                    context.warn(f"disk_deleted_content_unavailable:{meta.addr}")
                    continue
                args = (info.type, info.id) if info else ()
                location = {**origin, "path": path + (":" + name if name else ""), "archive_member": False,
                            "inode": meta.addr, "stream": name, "recovered_deleted": deleted,
                            "recovery_method": "filesystem-metadata",
                            "disk_offset": None, "timestamps_unix": {
                                label: getattr(meta, label, 0) for label in ("mtime", "atime", "ctime", "crtime")
                            }}
                if info and info.flags & tsk.TSK_FS_ATTR_NONRES:
                    extents = []
                    checked = True
                    truncated = False
                    for run in attribute:
                        if run.flags or not run.len:
                            checked = False
                            continue
                        disk_offset = origin["partition_offset"] + run.addr * fs.info.block_size
                        length = run.len * fs.info.block_size
                        if deleted and free is not None and not free.covers(disk_offset, length):
                            context.warn(f"disk_deleted_extent_reallocated:{meta.addr}:{disk_offset}")
                            break
                        if len(extents) == 256 and not truncated:
                            context.warn(f"disk_extent_list_truncated:{meta.addr}")
                            truncated = True
                        if len(extents) < 256:
                            extents.append({"file_offset": run.offset * fs.info.block_size,
                                            "disk_offset": disk_offset, "length": length})
                    else:
                        location["disk_extents"] = extents
                        if extents and extents[0]["file_offset"] == 0:
                            location["disk_offset"] = extents[0]["disk_offset"]
                        if deleted:
                            location["allocation_check"] = (
                                "free_at_acquisition" if checked and extents and free is not None else "incomplete"
                            )
                        self._materialize(lambda at, count: entry.read_random(at, count, *args),
                                          size, location, context, output)
                    continue
                self._materialize(lambda at, count: entry.read_random(at, count, *args),
                                  size, location, context, output)
        except (OSError, RuntimeError):
            context.warn(f"disk_file_read_failed:{meta.addr}")

    @staticmethod
    def _materialize(read, size, location, context, output):
        from . import extract_file

        if size > context.settings.max_disk_file_bytes:
            context.warn("disk_file_size_limit:" + location["path"])
            return
        context.check_disk_time()
        with tempfile.TemporaryDirectory(dir=context.scratch) as scratch:
            path = Path(scratch) / "file"
            with path.open("xb") as target:
                for offset in range(0, size, CHUNK):
                    context.check_disk_time()
                    amount = min(CHUNK, size - offset)
                    data = read(offset, amount)
                    if len(data) != amount:
                        raise OSError("short filesystem read")
                    target.write(data)
            with context.disk_file_budget():
                try:
                    artifacts, _ = extract_file(path, location["path"].rsplit("/", 1)[-1], context, (location,))
                except LimitExceeded as error:
                    if str(error) not in {"disk_file_artifact_limit", "disk_file_record_limit"}:
                        raise
                    context.warn(f"{error}:{location['path']}")
                else:
                    output.extend(artifacts)

    @staticmethod
    def _unallocated(paths, fs, sector_size, origin, context, ranges):
        tool = shutil.which("blkls")
        if not tool:
            context.warn("disk_carving_blkls_unavailable")
            return False
        base = origin["partition_offset"]
        block_size = fs.info.block_size
        command = [tool, "-Al", "-o", str(base // sector_size), "-b", str(sector_size), *map(str, paths)]
        with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as process:
            try:
                first = last = None
                for index, line in enumerate(process.stdout):
                    if index % 4096 == 0:
                        context.check_disk_time()
                    address, _, allocation = line.strip().partition(b"|")
                    if not address.isdigit() or allocation.lower() not in {b"f", b"0"}:
                        continue
                    block = int(address)
                    if first is not None and block != last + 1:
                        ranges.append(base + first * block_size, (last - first + 1) * block_size)
                        first = None
                    if first is None:
                        first = block
                    last = block
                if first is not None:
                    ranges.append(base + first * block_size, (last - first + 1) * block_size)
                success = process.wait() == 0
                if not success:
                    context.warn("disk_carving_allocation_walk_failed")
                return success
            finally:
                if process.poll() is None:
                    process.kill()

    def _carve(self, image, ranges, context, output, origin):
        candidates = 0
        for start, count in ranges:
            end = min(start + count, image.get_size())
            cursor = start
            while cursor < end:
                context.check_disk_time()
                try:
                    window = image.read(cursor, min(CHUNK + 7, end - cursor))
                    for match in MAGIC.finditer(window):
                        context.check_disk_time()
                        if match.start() >= CHUNK:
                            break
                        offset = cursor + match.start()
                        if offset < start:
                            continue
                        candidates += 1
                        if candidates > context.settings.max_members:
                            context.warn(f"disk_carving_candidate_limit:{origin['partition']}")
                            return
                        extension = next(kind for kind, (header, _) in HEADERS.items() if header == match[0])
                        footer = HEADERS[extension][1]
                        data = image.read(offset, min(CARVE_LIMIT, end - offset))
                        marker = data.find(footer, len(match[0]))
                        if marker < 0:
                            continue
                        length = marker + len(footer)
                        if extension == "zip":
                            if len(data) < marker + 22:
                                continue
                            length = marker + 22 + int.from_bytes(data[marker + 20:marker + 22], "little")
                            if length > len(data):
                                continue
                            from io import BytesIO
                            try:
                                with zipfile.ZipFile(BytesIO(data[:length])) as package:
                                    if "[Content_Types].xml" in package.namelist() and "word/document.xml" in package.namelist():
                                        extension = "docx"
                            except zipfile.BadZipFile:
                                continue
                        location = {**origin, "path": f"/$Carved/{offset}.{extension}", "disk_offset": offset,
                                    "archive_member": False, "inode": None, "recovered_deleted": True,
                                    "recovery_method": "contiguous-signature-carve"}
                        self._materialize(lambda at, amount: data[at:at + amount], length,
                                          location, context, output)
                        start = offset + length
                except (OSError, RuntimeError):
                    context.warn(f"disk_unreadable_range:{cursor}")
                cursor = max(cursor + CHUNK, start)
