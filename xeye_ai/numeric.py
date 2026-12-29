"""Inspectable numerical models for triage, summaries, and log alerts."""

from __future__ import annotations

import math
import re
from collections import Counter, defaultdict, deque
from datetime import datetime, timezone
from typing import Any

from .common import Observation, terms

MARKERS = re.compile(r"\b(fail(?:ed|ure)?|denied|invalid|overflow|unavailable|panic|timeout|rejected|error)\b", re.I)
TRANSFER = re.compile(r"\b(?:sent_bytes|transfer_bytes|size_bytes|bytes)\s*[:=]\s*(\d{1,15})\b", re.I)
AUTH = re.compile(r"\b(login|logon|sign.?in|auth(?:entication)?)\b", re.I)
IDENTITY = re.compile(r"\b(?:user|user_name|account|source|src|src_ip)\s*[:=]\s*([^\s,;]{1,128})", re.I)
RENAME = re.compile(r"\b(?:renamed?|move(?:d)?)\b.+\.(?:exe|dll|ps1|vbs|cmd|bat)\b", re.I)
PROCESS = re.compile(r"\b(?:process|image|executable)\s*[:=]\s*([^\s,;]{1,128})", re.I)
SALIENT = frozenset(("observed", "recorded", "detected", "failed", "access", "reported", "file", "transfer", "login"))
RECORD_TYPES = frozenset(("syslog_event", "web_access", "text", "event_field"))
INDICATORS = frozenset(("ipv4", "ipv6", "url", "domain", "email", "sha256", "sha1", "md5", "cve", "file_path",
                        "registry_key", "mac", "phone", "username", "btc_wallet", "eth_wallet"))


def vector(text: str) -> list[float]:
    """Compute passive log features independently of known labels or severity columns."""
    return [math.log1p(len(text)), math.log1p(len(terms(text))),
            sum(char.isdigit() for char in text) / max(1, len(text)), float(bool(MARKERS.search(text)))]


def average_path(count: int) -> float:
    """Isolation Forest expected terminal cost for a leaf of the given size."""
    if count <= 1:
        return 0.0
    if count == 2:
        return 1.0
    return 2.0 * (math.log(count - 1.0) + 0.5772156649015329) - 2.0 * (count - 1.0) / count


def isolation_score(model: dict[str, Any], row: list[float]) -> float:
    """Compute isolation score from the exported tree paths."""
    depth_total = 0.0
    for tree in model["trees"]:
        node, depth = 0, 0
        while tree["left"][node] != -1:
            feature = tree["features"][node]
            node = tree["left"][node] if row[feature] <= tree["thresholds"][node] else tree["right"][node]
            depth += 1
        depth_total += depth + average_path(tree["counts"][node])
    denominator = len(model["trees"]) * average_path(model["max_samples"])
    return 2 ** (-depth_total / denominator) if denominator else 0.0


def anomalies(model: dict[str, Any], rows: list[Observation]) -> list[tuple[str, float, list[Observation]]]:
    """Find selective log anomalies with deterministic, replayable triggers."""
    log_rows = [item for item in rows if item.type in RECORD_TYPES
                and (item.location.get("line") is not None or item.location.get("record") is not None)
                and (item.type != "text" or item.filename.lower().endswith((".log", ".syslog", ".txt")))]
    processes = Counter(match[1].casefold() for item in log_rows if (match := PROCESS.search(item.value)))
    findings: list[tuple[str, float, list[Observation]]] = []
    failed: dict[str, deque[tuple[float, Observation]]] = defaultdict(deque)
    seen_bursts: set[str] = set()
    for item in sorted(log_rows, key=lambda row: (row.timestamp or "", row.id)):
        text = item.value
        score = isolation_score(model, vector(text))
        if score >= model["threshold"]:
            findings.append(("statistical_outlier", score, [item]))
        moment = datetime.fromisoformat(item.timestamp) if item.timestamp else None
        if moment and AUTH.search(text):
            hour = moment.astimezone(timezone.utc).hour
            if hour < 6 or hour >= 22:
                findings.append(("off_hours_login_utc", 0.75, [item]))
            identity = IDENTITY.search(text)
            if identity and MARKERS.search(text):
                key = identity[1].lower()
                events = failed[key]
                at = moment.timestamp()
                while events and at - events[0][0] > 300:
                    events.popleft()
                if len(events) < 5:
                    seen_bursts.discard(key)
                events.append((at, item))
                if len(events) >= 5 and key not in seen_bursts:
                    findings.append(("failed_login_burst", 0.9, [row for _, row in list(events)[-5:]]))
                    seen_bursts.add(key)
        transfer = TRANSFER.search(text)
        if transfer and int(transfer[1]) >= 100 * 1024 * 1024:
            findings.append(("large_number_of_transfer_bytes", 0.85, [item]))
        if RENAME.search(text):
            findings.append(("rename_to_executable_extension", 0.8, [item]))
        process = PROCESS.search(text)
        if len(processes) >= 2 and sum(processes.values()) >= 5 and process and processes[process[1].casefold()] == 1:
            findings.append(("rare_process_in_selected_logs", 0.75, [item]))
    return findings


def summary_vector(text: str, relevance: float, recorded: bool, dated: bool) -> dict[str, float]:
    """Calculate extractive sentence salience features."""
    words = terms(text)
    return {"relevance": relevance, "observation": float(recorded), "has_time": float(dated),
            "salience": min(1.0, len(words & SALIENT) / 3), "length": min(1.0, len(words) / 25)}
