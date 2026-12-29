"""Deterministic, offline matching over extracted case evidence."""

from __future__ import annotations

import json
import re

from .common import Observation, STOP

FIND = re.compile(r"^(?:(?:please|can you|could you)\s+)?(?:find|locate|list|search\s+for|show(?:\s+me)?)\b", re.I)
TERM = re.compile(r'[\w]+(?:[.@:/\\-][\w]+)*', re.UNICODE)
QUOTED = re.compile(r'"([^"]+)"')
FILLER = STOP | {"find", "locate", "list", "search", "look", "show", "all", "case", "record", "records",
                 "mention", "mentions", "mentioning", "contain", "contains", "containing",
                 "related", "matching", "indexed", "there", "found", "please", "named", "called"}
GROUPS = {
    "email": ("Email", {"mail_body", "mail_header"}),
    "message": ("Message", {"chat_message", "chat_field"}),
    "file": ("File", {"file_inventory", "autopsy_file", "text", "document_text", "ocr_text",
                      "json_field", "csv_field", "mail_body", "chat_message"}),
    "log": ("Log or event", {"syslog_event", "windows_event", "web_access"}),
    "url": ("URL", {"url", "browser_visit"}),
    "hash": ("Hash", {"md5", "sha1", "sha256", "known_good", "known_bad", "file_inventory"}),
    "memory": ("Memory dump", {"memory_dump", "memory_system", "memory_process", "memory_thread",
                               "memory_module", "memory_exception", "memory_map", "memory_region"}),
}
GROUP = re.compile(r"^\s*(?:(?:all|the|any)\s+)?(emails?|messages?|files?|logs?|urls?|hash(?:es)?|memory)(?:\s+findings\b)?\b", re.I)


def _paths(location: dict) -> str:
    values = [location.get("path"), location.get("original_path")]
    for member in location.get("container") or ():
        if isinstance(member, dict):
            values.append(member.get("path"))
    return "\n".join(value for value in values if isinstance(value, str))


class CaseSearch:
    """Compile one question into index ranking and exact evidence matching rules."""

    def __init__(self, question: str) -> None:
        command = FIND.match(question.strip())
        self.explicit = command is not None
        text = question.strip()[command.end():] if command else question
        group = GROUP.match(text) if command else None
        if group:
            name = group[1].casefold()
            self.category, self.types = GROUPS["hash" if name == "hashes" else name.removesuffix("s")]
            text = text[group.end():]
        else:
            self.category, self.types = "Search match", None
        phrases = [match[1].strip() for match in QUOTED.finditer(text) if match[1].strip()]
        words = [word for word in TERM.findall(QUOTED.sub(" ", text)) if word.casefold() not in FILLER]
        needles = dict.fromkeys(value.casefold() for value in [*phrases, *words])
        self.needles = [
            re.compile(r"(?<!\w)" + re.escape(value) +
                       (r"(?!\d)" if re.fullmatch(r"\d{4}-\d{2}-\d{2}", value) else r"(?!\w)"), re.I)
            for value in needles
        ]

    def rank(self, value: str, filename: str, location: str, kind: str, timestamp: str | None) -> int:
        if self.types is not None and kind not in self.types:
            return 0
        if not self.needles:
            return int(self.types is not None)
        metadata = "\n".join((filename, _paths(json.loads(location)), timestamp or ""))
        content_hits = 0
        metadata_hits = 0
        for needle in self.needles:
            if needle.search(value):
                content_hits += 1
            elif needle.search(metadata):
                metadata_hits += 1
            elif self.explicit:
                return 0
        return 2 * content_hits + metadata_hits

    def span(self, value: str) -> tuple[int, int]:
        hits = [match for needle in self.needles if (match := needle.search(value))]
        if not hits:
            return 0, min(420, len(value))
        first = min(hits, key=lambda hit: hit.start())
        start = max(0, first.start() - 100)
        if start:
            prefix = value.find(" ", start, first.start())
            if prefix >= 0:
                start = prefix + 1
        return start, min(len(value), max(first.end(), start + 420))

    def matches(self, rows: list[Observation], limit: int = 12) -> tuple[list[dict], bool]:
        results = []
        seen = set()
        for row in rows:
            if not self.rank(row.value, row.filename, json.dumps(row.location), row.type, row.timestamp):
                continue
            key = (row.sha256, row.type, row.value, _paths(row.location), row.timestamp)
            if key in seen:
                continue
            if len(results) == limit:
                return results, True
            seen.add(key)
            start, end = self.span(row.value)
            results.append({**row.cite(start, end), "category": self.category, "artifact_type": row.type,
                            "timestamp": row.timestamp, "excerpt_truncated": start > 0 or end < len(row.value)})
        return results, False
