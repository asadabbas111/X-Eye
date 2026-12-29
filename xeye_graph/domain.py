"""Typed, serializable case projections and evidence observations."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from hashlib import sha256
from typing import Any

from xeye.store import canonical


def digest(value: Any) -> str:
    """Hash a canonical projection, feature token or versioned model."""
    return sha256(canonical(value).encode()).hexdigest()


@dataclass(frozen=True)
class Item:
    """One observed feature and an exact pointer into its stored source."""

    kind: str
    value: str
    citation: dict
    classification: str = "FACT"


@dataclass
class Profile:
    """Bounded evidence-backed features of a case or a public incident report."""

    id: str
    label: str
    origin: str
    occurred: str
    items: list[Item] = field(default_factory=list)
    narrative: list[Item] = field(default_factory=list)
    vector: list[float] = field(default_factory=list)
    encoder: str = ""
    archived: bool = False

    def payload(self) -> dict:
        """Serialize the projection for storage and reproducibility."""
        return asdict(self)

    @classmethod
    def read(cls, payload: dict) -> Profile:
        """Reconstruct a projection from its versioned wire shape."""
        data = dict(payload)
        for name in ("items", "narrative"):
            data[name] = [Item(**item) for item in data[name]]
        return cls(**data)


def link_id(left: str, right: str) -> str:
    """Stable identity for an undirected pair."""
    return digest(sorted((left, right)))[:32]
