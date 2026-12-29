"""Candidate blocking and auditable similarity features."""

from __future__ import annotations

import ipaddress
import json
import math
import unicodedata
from dataclasses import asdict
from datetime import date
from functools import lru_cache
from pathlib import Path

import idna
import numpy as np
import ppdeep
from rapidfuzz.distance import DamerauLevenshtein, JaroWinkler

from .domain import Item, Profile, digest

NAMES = ("exact", "domain", "username", "file", "semantic", "topic", "ttp", "time", "geo")
EXACT = frozenset(("ip", "domain", "hash", "wallet", "email", "username"))
RULE_PATH = Path(__file__).with_name("scoring.json")
# Fixed random vectors define three independent, versioned 8-bit LSH bands.
PROJECTIONS = np.random.default_rng(27164).standard_normal((3, 8, 384), dtype=np.float32)


@lru_cache(maxsize=1)
def confusables() -> dict[int, str]:
    """Load Unicode 16 confusable mappings from the vendored UTS #39 data."""
    mapping = {}
    with Path(__file__).with_name("confusables.txt").open(encoding="utf-8-sig") as handle:
        for row in handle:
            fields = row.split("#", 1)[0].strip().split(";")
            if len(fields) >= 2:
                key = int(fields[0].strip(), 16)
                mapping[key] = "".join(chr(int(code, 16)) for code in fields[1].split())
    return mapping


@lru_cache(maxsize=32768)
def unicode_domain(value: str) -> str:
    """Compare IDNA forms on decoded U-labels, treating malformed A-labels as opaque."""
    try:
        return idna.decode(value).casefold()
    except (idna.IDNAError, UnicodeError):
        return value.casefold()


@lru_cache(maxsize=32768)
def skeleton(value: str) -> str:
    """Normalize and apply Unicode confusable mappings before comparison."""
    folded = unicodedata.normalize("NFD", unicode_domain(value))
    return unicodedata.normalize("NFD", folded.translate(confusables()))


def day(value: str) -> int:
    """Return a Gregorian ordinal for a validated timestamp or date."""
    return date.fromisoformat(value[:10]).toordinal()


def distinct(profile: Profile, kinds) -> dict[tuple[str, str], Item]:
    """Prefer first verified source position per typed, normalized value."""
    return {(item.kind, item.value): item for item in reversed(profile.items) if item.kind in kinds}


class Rules:
    """Explicit baseline configuration and bounded candidate generators."""

    def __init__(self, path: Path = RULE_PATH) -> None:
        self.data = json.loads(path.read_text(encoding="utf-8"))
        self.benign = {name: set(values) for name, values in self.data["benign"].items()}
        weights = self.data["weights"]
        if (set(weights) != set(NAMES) or any(not math.isfinite(x) or x < 0 or x > 1 for x in weights.values())
                or not 0 < self.data["threshold"] < 100):
            raise ValueError("Invalid versioned scoring configuration")
        self.identity = digest(self.data)

    def common(self, kind: str, value: str) -> bool:
        """Exclude benign and non-public infrastructure from exact and fuzzy scores."""
        if kind == "ip":
            try:
                if not ipaddress.ip_address(value).is_global:
                    return True
            except ValueError:
                return True
        values = self.benign.get(kind, ())
        return value in values or (kind == "domain" and any(value.endswith("." + base) for base in values))

    def tokens(self, profile: Profile) -> set[str]:
        """Build the inverted exact, fuzzy, TTP, time/place and semantic indexes."""
        if profile.archived:
            return set()
        keys = set()
        for (kind, value), item in distinct(profile, EXACT | {"ssdeep", "ttp", "topic"}).items():
            if self.common(kind, value):
                continue
            if kind in EXACT or kind in {"ttp", "topic"}:
                keys.add(kind + ":" + value)
            if kind in {"domain", "username", "ssdeep"}:
                keys.update(fuzzy_keys(item))
        months = {day(item.value) // 30 for item in profile.items if item.kind == "time"}
        locations = {item.value for item in profile.items if item.kind == "geo"}
        for item in profile.items:
            if item.kind == "point":
                latitude, longitude = map(float, item.value.split(","))
                # Latitude bands avoid longitude wraparound and converge correctly near the poles.
                band = math.floor(latitude / 3)
                keys.update(f"latitude:{band + neighbor}" for neighbor in (-1, 0, 1))
        for month in months:
            keys.update(f"place:{place}:{bucket}" for place in locations for bucket in (month - 1, month, month + 1))
        if len(profile.vector) == 384:
            for band, values in enumerate(PROJECTIONS @ np.asarray(profile.vector, dtype=np.float32)):
                bits = sum((1 << idx) for idx, value in enumerate(values) if value >= 0)
                keys.add(f"semantic:{band}:{bits}")
        # Index digests, so the operational index does not duplicate private indicators.
        return {key.split(":", 1)[0] + ":" + digest(key)[:32] for key in keys}


@lru_cache(maxsize=32768)
def _fuzzy_keys(kind: str, value: str) -> frozenset[str]:
    if kind == "domain":
        host = unicode_domain(value)
        if len(host) < 5:
            return frozenset()
        edits = [host] + [host[:pos] + host[pos + 1:] for pos in range(len(host))]
        return frozenset(["glyph:" + skeleton(value), *("domedit:" + edit for edit in edits)])
    if kind == "username" and len(value) >= 5:
        return frozenset(["userprefix:" + value[:3], *("usergram:" + value[i:i + 3] for i in range(len(value) - 2))])
    if kind == "ssdeep":
        parts = value.split(":")
        return frozenset("fhash:" + field[i:i + 7] for field in parts[1:] for i in range(len(field) - 6))
    return frozenset()


def fuzzy_keys(item: Item) -> frozenset[str]:
    """Return blocking keys that can be checked with the exact fuzzy comparator."""
    return _fuzzy_keys(item.kind, item.value)


def _match(kind: str, original: str, variant: str) -> tuple[float, str]:
    if original == variant and kind != "ssdeep":
        return 0, ""
    if kind == "domain":
        first, second = unicode_domain(original), unicode_domain(variant)
        if first == second:
            return 0, ""
        if skeleton(original) == skeleton(variant):
            return 1., "Unicode confusable skeleton"
        edits = DamerauLevenshtein.distance(first, second, score_cutoff=1)
        if edits == 1 and min(len(first), len(second)) >= 8 and first.rpartition(".")[2] == second.rpartition(".")[2]:
            return .82, "One Damerau–Levenshtein edit in the same top-level domain"
    elif kind == "username":
        similarity = JaroWinkler.similarity(original, variant)
        if similarity >= .88:
            return similarity, "Jaro–Winkler username similarity"
    else:
        score = ppdeep.compare(original, variant)
        if score >= 65:
            return score / 100, "ssdeep fuzzy hash similarity"
    return 0, ""


def _support(left: Item, right: Item, measure: float, method: str) -> dict:
    return {"left": asdict(left), "right": asdict(right), "similarity": round(measure, 6), "method": method}


def _date_pairs(left: Profile, right: Profile) -> list[dict]:
    dates = sorted((day(item.value), side, i, item)
                   for side, profile in enumerate((left, right)) for i, item in enumerate(profile.items)
                   if item.kind == "time")
    pairs = ((abs(a[0] - b[0]), a, b) for a, b in zip(dates, dates[1:]) if a[1] != b[1])
    best = min(pairs, default=None, key=lambda pair: pair[0])
    if best is None or best[0] > 30:
        return []
    gap, a, b = best
    first, second = (a, b) if a[1] == 0 else (b, a)
    return [_support(first[3], second[3], 1 - gap / 31, f"Observed dates {gap} days apart")]


def _geo_pairs(left: Profile, right: Profile) -> list[dict]:
    points = [[(item, tuple(map(math.radians, map(float, item.value.split(",")))))
               for item in profile.items if item.kind == "point"] for profile in (left, right)]
    best = None
    best_km = 251.
    for first, (lat_a, lon_a) in points[0]:
        for second, (lat_b, lon_b) in points[1]:
            angle = math.sin((lat_b - lat_a) / 2) ** 2 + math.cos(lat_a) * math.cos(lat_b) * math.sin((lon_b - lon_a) / 2) ** 2
            kilometers = 12742 * math.asin(min(1., math.sqrt(angle)))
            if kilometers <= 250 and kilometers < best_km:
                best, best_km = (first, second), kilometers
    if best is None:
        return []
    return [_support(*best, max(.05, 1 - best_km / 250), f"Reported coordinates {best_km:.1f} km apart")]


def features(left: Profile, right: Profile, rules: Rules, rarity: dict[tuple[str, str], float]) -> tuple[dict, dict]:
    """Score each signal and retain every contributing exact item and cited inference."""
    facts_left = distinct(left, EXACT | {"ssdeep", "ttp", "geo", "topic"})
    facts_right = distinct(right, EXACT | {"ssdeep", "ttp", "geo", "topic"})
    support: dict[str, list[dict]] = {name: [] for name in NAMES}
    values = dict.fromkeys(NAMES, 0.)
    for key in sorted(facts_left.keys() & facts_right.keys()):
        kind, value = key
        if kind in EXACT and not rules.common(kind, value):
            strength = rarity.get(key, 1.) * ({"email": .82, "username": .65, "ip": .75}.get(kind, 1.))
            support["exact"].append(_support(facts_left[key], facts_right[key], strength, "Exact normalized value, public-reference IDF"))
        if kind in {"ttp", "geo"}:
            support[kind].append(_support(facts_left[key], facts_right[key], 1., "Shared ATT&CK identifier" if kind == "ttp" else "Shared reported country"))
        if kind == "topic":
            support["topic"].append(_support(facts_left[key], facts_right[key], 1., "Same name explicitly reported next to malware, ransomware or botnet"))
    values["exact"] = 1 - math.prod(1 - .85 * item["similarity"] for item in support["exact"])
    techniques = {key for key in facts_left.keys() | facts_right.keys() if key[0] == "ttp"}
    values["ttp"] = len(support["ttp"]) / len(techniques) if techniques else 0.
    support["geo"].extend(_geo_pairs(left, right))
    values["geo"] = max((item["similarity"] for item in support["geo"]), default=0.)
    for kind, signal in (("domain", "domain"), ("username", "username"), ("ssdeep", "file")):
        block: dict[str, dict[str, Item]] = {}
        for key, item in facts_right.items():
            if key[0] == kind and not rules.common(*key):
                for token in fuzzy_keys(item):
                    block.setdefault(token, {})[item.value] = item
        matches = []
        for key, first in facts_left.items():
            if key[0] != kind or rules.common(*key):
                continue
            candidates = {value: item for token in fuzzy_keys(first) for value, item in block.get(token, {}).items()}
            for second in candidates.values():
                if kind == "ssdeep" and first.citation["sha256"] == second.citation["sha256"]:
                    continue
                score, method = _match(kind, first.value, second.value)
                if score:
                    matches.append((score, first, second, method))
        if matches:
            score, first, second, method = max(matches, key=lambda entry: (entry[0], entry[1].value, entry[2].value))
            values[signal] = score
            support[signal].append(_support(first, second, score, method))
    if left.encoder and left.encoder == right.encoder and left.vector and right.vector and left.narrative and right.narrative:
        cosine = float(np.dot(left.vector, right.vector))
        values["semantic"] = max(0., min(1., (cosine - .48) / .52))
        if values["semantic"]:
            support["semantic"] = [_support(a, b, cosine, f"Local narrative cosine ({left.encoder})")
                                   for a, b in zip(left.narrative, right.narrative, strict=False)]
            # Include any additional excerpts used by either mean embedding.
            if len(left.narrative) != len(right.narrative):
                longer, other = (left.narrative, right.narrative) if len(left.narrative) > len(right.narrative) else (right.narrative, left.narrative)
                for item in longer[len(other):]:
                    a, b = (item, other[0]) if longer is left.narrative else (other[0], item)
                    support["semantic"].append(_support(a, b, cosine, f"Additional narrative excerpt ({left.encoder})"))
    support["time"] = _date_pairs(left, right)
    values["time"] = support["time"][0]["similarity"] if support["time"] else 0.
    # Shared labels contribute only alongside independently measured narrative agreement.
    if support["topic"] and values["semantic"] >= .15:
        values["topic"] = 1.
    else:
        support["topic"] = []
    if not (values["exact"] >= .15 or values["domain"] or values["file"] or
            (values["username"] and (values["semantic"] >= .45 or values["ttp"])) or
            values["topic"] or
            (values["ttp"] and values["semantic"] >= .25) or
            (values["semantic"] >= .70 and values["geo"] and values["time"])):
        return values, {}
    return values, {key: val for key, val in support.items() if val}
