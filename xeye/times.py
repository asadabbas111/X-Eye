"""Normalize source time observations without silently inventing an offset."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from zoneinfo import ZoneInfo

ISO = r"\d{4}[-:]\d\d[-:]\d\d[T ]\d\d:\d\d:\d\d(?:[.,]\d+)?(?:[ ]?(?:Z|[+-]\d\d:?\d\d))?"
CLF = r"\d{1,2}/[A-Za-z]{3}/\d{4}:\d\d:\d\d:\d\d [+-]\d{4}"
FRACTIONS = re.compile(r"(?<=\d{2}:\d{2}:\d{2})([.,]\d{6})\d+")
TIMES = re.compile(rf"(?<!\d)(?:{ISO}|{CLF})(?!\d)")


def normalize_time(raw: str | datetime, zone: str = "") -> tuple[str | None, str | None]:
    """Return UTC and the source offset or explicitly configured IANA timezone."""
    original = raw if isinstance(raw, str) else raw.isoformat()
    if isinstance(raw, str):
        raw = raw.strip()
        if re.fullmatch(r"\d{4}-?\d{2}-?\d{2}", raw):
            return None, None
        iso = re.sub(r"^(\d{4}):(\d\d):(\d\d)", r"\1-\2-\3", raw)
        iso = FRACTIONS.sub(r"\1", iso).removesuffix(" UTC") + ("Z" if iso.endswith(" UTC") else "")
        try:
            moment = datetime.fromisoformat(iso.replace("Z", "+00:00"))
        except ValueError:
            try:
                moment = datetime.strptime(raw, "%d/%b/%Y:%H:%M:%S %z")
            except ValueError:
                try:
                    moment = parsedate_to_datetime(raw)
                except (ValueError, TypeError, OverflowError):
                    return None, None
    else:
        moment = raw
    if moment.tzinfo is None:
        if not zone or (isinstance(original, str) and original.endswith("-0000")):
            return None, None
        tz = ZoneInfo(zone)
        first = moment.replace(tzinfo=tz, fold=0)
        second = moment.replace(tzinfo=tz, fold=1)
        if first.utcoffset() != second.utcoffset():
            return None, zone
        moment = first
        label = zone
    else:
        offset = moment.strftime("%z")
        explicit = re.search(r"(Z|[+-]\d{2}:?\d{2}|UTC|GMT)\s*$", original)
        label = explicit.group(1) if explicit else f"{offset[:3]}:{offset[3:]}"
    try:
        return moment.astimezone(timezone.utc).isoformat(timespec="microseconds"), label
    except (OverflowError, ValueError):
        return None, label
