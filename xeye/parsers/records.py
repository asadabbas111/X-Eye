"""Text, structured files, chat exports and forensic CSV listings."""

from __future__ import annotations

import csv
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..models import Artifact, EvidenceError, InputFile
from .base import BaseParser, Context, LimitExceeded, text_open

TIME_KEYS = {"timestamp", "datetime", "date", "dateutc", "dateunixtime", "timecreated", "systemtime",
             "created", "createdat", "createdtime", "modified", "modifiedat", "modifiedtime",
             "accessed", "accessedtime", "changed", "changedtime", "lastvisit", "mtime", "atime", "ctime", "crtime"}
CHAT = re.compile(
    r"^\[?(?P<day>\d{1,2})[./-](?P<month>\d{1,2})[./-](?P<year>\d{2}|\d{4}),?\s+"
    r"(?P<time>\d{1,2}:\d{2}(?::\d{2})?(?:\s*[AP]M)?)"
    r"(?:\]\s*|\s+-\s+)(?P<author>[^:\r\n]{1,128}):\s*(?P<body>.*)$", re.I,
)
APACHE = re.compile(r'^\S+ \S+ \S+ \[(?P<time>[^\]]+)\] "[^"]*" \d{3}(?:\s|$)')
SYSLOG = re.compile(r"^(?:<\d{1,3}>\d{0,3}\s?|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})")
TELEGRAM = re.compile(
    r"^\[(?P<time>\d{4}-\d\d-\d\d[T ]\d\d:\d\d(?::\d\d)?(?:Z|[+-]\d\d:?\d\d)?)\]"
    r"\s*(?P<author>[^:\r\n]{1,128}):\s*(?P<body>.*)$"
)
PII_FIELD = re.compile(r"(?i)(name|mail|phone|sender|recipient|principal|user|account|message|body)")


def _suffix(source: InputFile) -> str:
    return Path(source.name).suffix.lower()


def _sample(source: InputFile) -> str:
    with text_open(source.path) as stream:
        return stream.read(4096)


def _key(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", value.lower())


def _time_value(key: str, value: Any) -> str | datetime | None:
    if _key(key) not in TIME_KEYS or value is None:
        return None
    try:
        if _key(key) == "dateunixtime":
            return datetime.fromtimestamp(int(value), timezone.utc)
        return str(value)
    except (TypeError, ValueError, OSError, OverflowError):
        return str(value)


class TxtParser(BaseParser):
    """Extract line-oriented text with one-based line locations."""

    method = "text-v1"
    priority = 0

    def can_parse(self, source: InputFile) -> bool:
        return source.mime == "text"

    def parse(self, source: InputFile, context: Context) -> list[Artifact]:
        output: list[Artifact] = []
        try:
            with text_open(source.path) as reader:
                for number, line in enumerate(reader, 1):
                    if "\ufffd" in line:
                        context.warn("text_decoding_replacement")
                    context.observe(output, line.rstrip("\r\n"), source.location(line=number), self.method,
                                    timestamp=self.timestamp(line), kind=self.kind)
        except LimitExceeded as error:
            if not source.members or source.members[0].get("archive_member", True):
                raise
            context.warn_source_limit(source, error)
        return output

    kind = "text"

    def timestamp(self, line: str) -> str | None:
        """Return a format-specific timestamp or defer to generic extraction."""
        return None


class ApacheNginxParser(TxtParser):
    """Extract common and combined web access logs."""

    method = "apache-nginx-access-v1"
    priority = 78
    kind = "web_access"

    def can_parse(self, source: InputFile) -> bool:
        return source.mime == "text" and any(APACHE.match(line) for line in _sample(source).splitlines())

    def timestamp(self, line: str) -> str | None:
        match = APACHE.match(line)
        return match["time"] if match else None


class SyslogParser(TxtParser):
    """Extract RFC 5424 and traditional RFC 3164-style lines."""

    method = "syslog-v1"
    priority = 75
    kind = "syslog_event"

    def can_parse(self, source: InputFile) -> bool:
        return source.mime == "text" and (_suffix(source) == ".syslog" or any(
            SYSLOG.match(line) for line in _sample(source).splitlines()
        ))

    def timestamp(self, line: str) -> str | None:
        match = re.match(r"[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}", line)
        return match.group() if match else None


class CsvParser(BaseParser):
    """Retain logical CSV row and original starting line for every field."""

    method = "csv-v1"
    priority = 60
    kind = "csv_field"

    def can_parse(self, source: InputFile) -> bool:
        return source.mime == "text" and _suffix(source) in {".csv", ".tsv"}

    def parse(self, source: InputFile, context: Context) -> list[Artifact]:
        output: list[Artifact] = []
        try:
            with text_open(source.path) as stream:
                delimiter = "\t" if _suffix(source) == ".tsv" else ","
                rows = csv.reader(stream, delimiter=delimiter, strict=True)
                names = next(rows, [])
                if len(names) > 256:
                    raise LimitExceeded("csv_column_limit")
                ordinal = 1
                while True:
                    line = rows.line_num + 1
                    columns = next(rows, None)
                    if columns is None:
                        break
                    ordinal += 1
                    if len(columns) > 256 or ordinal > context.settings.max_records:
                        raise LimitExceeded("csv_shape_limit")
                    for index, value in enumerate(columns, 1):
                        field = names[index - 1] if index <= len(names) else ""
                        context.observe(
                            output, value, source.location(row=ordinal, line=line, column=index, field=field[:120]),
                            self.method, kind=self.kind, timestamp=_time_value(field, value),
                            pii=bool(PII_FIELD.search(field)),
                        )
        except csv.Error as error:
            raise EvidenceError("corrupt_csv") from error
        return output


class ForensicListingParser(CsvParser):
    """Handle Autopsy and Sleuth Kit CSV listings with file-time fields."""

    method = "autopsy-tsk-listing-v1"
    priority = 65
    kind = "forensic_listing_field"

    def can_parse(self, source: InputFile) -> bool:
        if not super().can_parse(source):
            return False
        name = source.name.casefold()
        header = _key(_sample(source).split("\n", 1)[0])
        signaled = any(label in name for label in ("autopsy", "sleuth", "fls-", "tsk-"))
        recognizable = any(label in header for label in ("md5hash", "metaddr", "modifiedtime", "crtime"))
        return signaled or recognizable and ("name" in header or "path" in header)


class JsonParser(BaseParser):
    """Extract scalar values with RFC 6901 JSON Pointer locations."""

    method = "json-v1"
    priority = 65
    kind = "json_field"

    def can_parse(self, source: InputFile) -> bool:
        return source.mime == "text" and (_suffix(source) == ".json" or _sample(source).lstrip()[:1] in ("{", "["))

    def parse(self, source: InputFile, context: Context) -> list[Artifact]:
        output: list[Artifact] = []
        try:
            with text_open(source.path) as stream:
                payload = json.load(stream, object_pairs_hook=_strict_object)
        except (ValueError, RecursionError) as error:
            raise EvidenceError("corrupt_json") from error

        def visit(item: Any, pointer: str, field: str = "", depth: int = 0) -> None:
            if depth > 80:
                raise LimitExceeded("json_depth_limit")
            if isinstance(item, dict):
                for name, value in item.items():
                    visit(value, pointer + "/" + name.replace("~", "~0").replace("/", "~1"), name, depth + 1)
            elif isinstance(item, list):
                for index, value in enumerate(item):
                    visit(value, f"{pointer}/{index}", field, depth + 1)
            elif item is not None:
                raw = item if isinstance(item, str) else json.dumps(item)
                context.observe(output, raw, source.location(pointer=pointer), self.method, kind=self.kind,
                                timestamp=_time_value(field, item), pii=bool(PII_FIELD.search(field)))

        visit(payload, "")
        return output


def _strict_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate JSON object key")
    return obj


class ChatJsonParser(JsonParser):
    """Locate Telegram Desktop and WhatsApp structured message fields."""

    method = "chat-json-v1"
    priority = 73
    kind = "chat_field"

    def can_parse(self, source: InputFile) -> bool:
        if not super().can_parse(source):
            return False
        header = _sample(source)
        return bool(re.search(r'"(?:messages|date_unixtime|from_id|chatId)"\s*:', header)) or bool(
            re.search(r"(telegram|whatsapp)", source.name, re.I)
        )


class ChatTextParser(BaseParser):
    """Parse common WhatsApp text exports and preserve continuation lines."""

    method = "chat-text-v1"
    priority = 79

    def can_parse(self, source: InputFile) -> bool:
        return source.mime == "text" and any(CHAT.match(line.lstrip("\u200e\u200f")) for line in _sample(source).splitlines())

    def parse(self, source: InputFile, context: Context) -> list[Artifact]:
        output: list[Artifact] = []
        timestamp = None
        with text_open(source.path) as reader:
            for number, line in enumerate(reader, 1):
                line = line.rstrip("\r\n").lstrip("\u200e\u200f")
                match = CHAT.match(line)
                if match:
                    timestamp = self._date(match, context)
                    context.observe(output, match["author"], source.location(line=number, field="author"),
                                    self.method, kind="chat_author", pii=True)
                    context.observe(output, match["body"], source.location(line=number, field="message"),
                                    self.method, kind="chat_message", pii=True, timestamp=timestamp)
                else:
                    context.observe(output, line, source.location(line=number, field="continuation"),
                                    self.method, kind="chat_message", pii=True, timestamp=timestamp)
        return output

    @staticmethod
    def _date(match: re.Match[str], context: Context) -> str | None:
        day, month, year = (int(match[key]) for key in ("day", "month", "year"))
        if day <= 12 and month <= 12:
            context.warn("ambiguous_chat_date")
            return None
        if month > 12:
            day, month = month, day
        year = 2000 + year if year < 100 else year
        clock = match["time"].upper()
        for pattern in ("%H:%M:%S", "%H:%M", "%I:%M:%S %p", "%I:%M %p"):
            try:
                parsed = datetime.strptime(clock, pattern)
                return parsed.replace(year=year, month=month, day=day).isoformat()
            except ValueError:
                continue
        context.warn("invalid_chat_date")
        return None


class TelegramTextParser(BaseParser):
    """Handle plain-text Telegram transcripts with bracketed ISO timestamps."""

    method = "telegram-text-v1"
    priority = 79

    def can_parse(self, source: InputFile) -> bool:
        return source.mime == "text" and any(TELEGRAM.match(line) for line in _sample(source).splitlines())

    def parse(self, source: InputFile, context: Context) -> list[Artifact]:
        output: list[Artifact] = []
        timestamp = None
        with text_open(source.path) as stream:
            for number, line in enumerate(stream, 1):
                line = line.rstrip("\r\n")
                match = TELEGRAM.match(line)
                if match:
                    timestamp = match["time"]
                    context.observe(output, match["author"], source.location(line=number, field="author"),
                                    self.method, kind="chat_author", pii=True)
                    line = match["body"]
                context.observe(output, line, source.location(line=number, field="message"),
                                self.method, kind="chat_message", pii=True, timestamp=timestamp)
        return output
