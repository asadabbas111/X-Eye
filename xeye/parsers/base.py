"""Parser contract, registry and shared limits for source-located observations."""

from __future__ import annotations

from abc import ABC, abstractmethod
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from time import monotonic
from typing import TYPE_CHECKING, Callable, ClassVar, Iterator

from ..config import Settings
from ..indicators import PII_TYPES, indicators
from ..models import Artifact, EvidenceError, InputFile, Location
from ..times import TIMES, normalize_time

if TYPE_CHECKING:
    from ..deep_scan import DeepScanner


class LimitExceeded(EvidenceError):
    """A shared per-evidence processing budget was exhausted."""


class BaseParser(ABC):
    """Register concrete parsers by their versioned method and priority."""

    registry: ClassVar[list[BaseParser]] = []
    method: ClassVar[str]
    priority: ClassVar[int] = 50

    def __init_subclass__(cls, **kwargs: object) -> None:
        super().__init_subclass__(**kwargs)
        if "method" in cls.__dict__:
            cls.registry.append(cls())

    @abstractmethod
    def can_parse(self, source: InputFile) -> bool:
        """Decide whether this parser handles the detected input."""

    @abstractmethod
    def parse(self, source: InputFile, context: Context) -> list[Artifact]:
        """Extract observations from a verified copy or an archive member."""


@dataclass
class Context:
    """Share limits, OCR settings and warnings across one extraction."""

    settings: Settings
    scratch: Path
    records: int = 0
    artifacts: int = 0
    members: int = 0
    expanded: int = 0
    warnings: list[str] = field(default_factory=list)
    password: str | None = field(default=None, repr=False)
    progress: Callable[[int, int], None] | None = None
    scanner: DeepScanner | None = field(default=None, repr=False)
    root_name: str = ""
    disk_deadline: float | None = None
    _disk_file_limits: tuple[int, int] | None = field(default=None, init=False, repr=False)

    @contextmanager
    def disk_file_budget(self) -> Iterator[None]:
        """Reserve only a portion of the shared limits for one file and its descendants."""
        previous = self._disk_file_limits
        self._disk_file_limits = (
            self.records + self.settings.max_disk_file_records,
            self.artifacts + self.settings.max_disk_file_artifacts,
        )
        try:
            yield
        finally:
            self._disk_file_limits = previous

    def warn_source_limit(self, source: InputFile, error: LimitExceeded) -> None:
        self.warn(str(error))
        self.warn("limit_at:" + " -> ".join([self.root_name, *(entry["path"] for entry in source.members)]))

    def check_disk_time(self) -> None:
        if self.disk_deadline is not None and monotonic() >= self.disk_deadline:
            raise LimitExceeded("disk_scan_time_limit")

    def warn(self, code: str) -> None:
        """Record a bounded diagnostic visible on the processing run."""
        if len(self.warnings) < 200:
            self.warnings.append(code[:300])

    def add(self, output: list[Artifact], artifact: Artifact) -> None:
        """Limit the combined results of parent and child parsers."""
        if self.artifacts >= self.settings.max_artifacts:
            raise LimitExceeded("artifact_limit")
        if self._disk_file_limits and self.artifacts >= self._disk_file_limits[1]:
            raise LimitExceeded("disk_file_artifact_limit")
        self.artifacts += 1
        output.append(artifact)

    def observe(
        self, output: list[Artifact], text: str, location: Location, method: str,
        *, kind: str = "text", confidence: float = 1.0,
        timestamp: str | datetime | None = None, pii: bool = False,
    ) -> None:
        """Store a readable observation, its indicators and each located time."""
        if self.records >= self.settings.max_records:
            raise LimitExceeded("record_limit")
        if self._disk_file_limits and self.records >= self._disk_file_limits[0]:
            raise LimitExceeded("disk_file_record_limit")
        self.records += 1
        events = list(TIMES.finditer(text[:16_384]))
        if len(text) > 16_384:
            self.warn("record_truncated")
        text = text[:16_384]
        hits = list(indicators(text))
        primary = timestamp if timestamp is not None else (events[0].group() if events else None)
        at, zone = normalize_time(primary, self.settings.timezone) if primary is not None else (None, None)
        sensitive = pii or any(hit[0] in PII_TYPES for hit in hits)
        if text.strip():
            self.add(output, Artifact(kind, text, text, location, method, confidence, at, zone, sensitive))
        for label, value, normalized, start, end in hits:
            self.add(output, Artifact(
                label, value, normalized, {**location, "char_start": start, "char_end": end},
                method + "/indicators-v1", confidence, at, zone,
                pii or label in PII_TYPES or (label == "url" and sensitive),
            ))
        located_times: list[tuple[str, Location]] = []
        if timestamp is not None:
            value = timestamp.isoformat() if isinstance(timestamp, datetime) else timestamp
            located_times.append((value, {**location, "timestamp_field": True}))
        located_times.extend(
            (match.group(), {**location, "char_start": match.start(), "char_end": match.end()})
            for match in events if match.group() != timestamp
        )
        for value, position in located_times:
            normalized, tz = normalize_time(value, self.settings.timezone)
            if not normalized:
                self.warn("timestamp_timezone_unknown_or_invalid")
            self.add(output, Artifact("timestamp", value, normalized or value, position, method,
                                      confidence, normalized, tz))


def text_open(path: Path):
    """Read UTF-8, BOM-marked UTF-16 or byte-preserving replacement text."""
    with path.open("rb") as stream:
        bom = stream.read(3)
    return path.open("r", encoding="utf-16" if bom.startswith((b"\xff\xfe", b"\xfe\xff"))
                     else "utf-8-sig", errors="replace", newline="")
