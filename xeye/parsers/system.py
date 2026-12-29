"""Windows event logs and Chrome/Firefox exported history databases."""

from __future__ import annotations

import sqlite3
from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from defusedxml import ElementTree

from ..models import Artifact, EvidenceError, InputFile
from ..store import canonical
from ..times import normalize_time
from .base import BaseParser, Context, LimitExceeded

CHROME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
UNIX_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


@contextmanager
def evidence_database(path: Path):
    """Open a standalone evidence snapshot with writes and sidecar creation disabled."""
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA query_only=ON")
        yield db


def ordinary_tables(db: sqlite3.Connection) -> set[str]:
    """Find stored tables while excluding views and virtual tables."""
    return {
        row[0] for row in db.execute(
            """SELECT name FROM sqlite_schema WHERE type='table' AND
               upper(ltrim(sql)) LIKE 'CREATE TABLE %'"""
        )
    }


class EvtxParser(BaseParser):
    """Decode binary EVTX records to JSON event observations and fields."""

    method = "evtx-v1"
    priority = 80

    def can_parse(self, source: InputFile) -> bool:
        return source.mime == "evtx"

    def parse(self, source: InputFile, context: Context) -> list[Artifact]:
        from Evtx.Evtx import Evtx

        output: list[Artifact] = []
        try:
            with Evtx(str(source.path)) as log:
                for index, record in enumerate(log.records(), 1):
                    if index > context.settings.max_records:
                        raise LimitExceeded("event_record_limit")
                    try:
                        xml = ElementTree.fromstring(record.xml())
                        self._event(xml, source, context, output, index, record.offset())
                    except (LimitExceeded, MemoryError):
                        raise
                    except Exception:
                        context.warn("evtx_record_could_not_decode")
        except (LimitExceeded, MemoryError):
            raise
        except Exception as error:
            raise EvidenceError("corrupt_evtx") from error
        if not output:
            raise EvidenceError("evtx_no_readable_records")
        return output

    def _event(
        self, xml: Any, source: InputFile, context: Context, output: list[Artifact], index: int, offset: int,
    ) -> None:
        system = xml.find(f"{NS}System")
        if system is None:
            system = xml.find("System")
        if system is None:
            raise ValueError("Missing event system fields")
        fields: dict[str, Any] = {}
        raw_time: str | None = None
        for node in system:
            name = node.tag.rsplit("}", 1)[-1]
            fields[name] = {"attributes": dict(node.attrib), "text": node.text}
            if name == "TimeCreated":
                raw_time = node.get("SystemTime")
        data = [
            {"field": node.get("Name", node.tag.rsplit("}", 1)[-1]), "text": node.text or "",
             "attributes": dict(node.attrib)}
            for parent in xml if parent is not system
            for node in parent.iter() if len(node) == 0 and (node.text or node.attrib)
        ]
        location = source.location(record=index, offset=offset, offset_unit="byte")
        normalized, zone = normalize_time(raw_time, context.settings.timezone) if raw_time else (None, None)
        record_json = canonical({"system": fields, "data": data})
        if len(record_json) > 65_536:
            raise LimitExceeded("event_record_size_limit")
        context.add(output, Artifact("windows_event", record_json, record_json, location,
                                     self.method, 1.0, normalized, zone, pii=True))
        if raw_time:
            context.observe(output, raw_time, {**location, "field": "System.TimeCreated"}, self.method,
                            kind="event_field", timestamp=raw_time)
        for key in ("Provider", "Computer", "Channel"):
            value = fields.get(key)
            if value:
                context.observe(output, value["text"] or canonical(value["attributes"]),
                                {**location, "field": f"System.{key}"}, self.method, kind="event_field", pii=True)
        for occurrence, field in enumerate(data, 1):
            context.observe(output, field["text"] or canonical(field["attributes"]),
                            {**location, "field": field["field"], "occurrence": occurrence},
                            self.method, kind="event_field", pii=True)


class BrowserHistoryParser(BaseParser):
    """Analyze exported, checkpointed Chrome and Firefox SQLite history."""

    method = "browser-sqlite-v1"
    priority = 80

    def can_parse(self, source: InputFile) -> bool:
        return source.mime == "sqlite"

    def parse(self, source: InputFile, context: Context) -> list[Artifact]:
        output: list[Artifact] = []
        try:
            with evidence_database(source.path) as db:
                tables = ordinary_tables(db)
                if {"urls", "visits"} <= tables:
                    browser, table, epoch = "chrome", "visits", CHROME_EPOCH
                    query = "SELECT v.id,u.url,u.title,v.visit_time FROM visits v JOIN urls u ON u.id=v.url ORDER BY v.id"
                elif {"moz_places", "moz_historyvisits"} <= tables:
                    browser, table, epoch = "firefox", "moz_historyvisits", UNIX_EPOCH
                    query = ("SELECT v.id,p.url,p.title,v.visit_date FROM moz_historyvisits v "
                             "JOIN moz_places p ON p.id=v.place_id ORDER BY v.id")
                else:
                    raise EvidenceError("unsupported_browser_sqlite_schema")
                for row_id, url, title, ticks in db.execute(query):
                    try:
                        moment = epoch + timedelta(microseconds=int(ticks)) if ticks and int(ticks) > 0 else None
                    except (ValueError, TypeError, OverflowError):
                        moment = None
                        context.warn("invalid_browser_timestamp")
                    location = source.location(table=table, record_id=row_id, browser=browser)
                    context.observe(output, str(url or ""), {**location, "field": "url"}, self.method,
                                    kind="browser_visit", timestamp=moment, pii=True)
                    if title:
                        context.observe(output, str(title), {**location, "field": "title"}, self.method,
                                        kind="browser_title", pii=True)
        except sqlite3.Error as error:
            raise EvidenceError("corrupt_or_incompatible_browser_sqlite") from error
        return output
