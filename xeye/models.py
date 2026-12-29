"""Value types shared by the parser, worker and storage adapters."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

Location = dict[str, Any]


class EvidenceError(ValueError):
    """Evidence or a configured evidence limit prevented processing."""


class RetryableError(Exception):
    """A local dependency or transient I/O failure may recover on retry."""


@dataclass(frozen=True)
class Artifact:
    """A source-located observation pending run and evidence assignment."""

    type: str
    value: str
    normalized_value: str
    location: Location
    extraction_method: str
    confidence: float
    timestamp: str | None = None
    original_timezone: str | None = None
    pii: bool = False


@dataclass(frozen=True)
class InputFile:
    """A disposable working copy and its location within the original."""

    path: Path
    name: str
    mime: str
    members: tuple[Location, ...] = ()

    def location(self, **position: Any) -> Location:
        """Locate content within the evidence and any nested archive members."""
        return {"container": list(self.members), **position}
