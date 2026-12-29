"""Sanitized public documents, predictable URL keys and portable manifests."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from bs4 import BeautifulSoup

from .config import REGISTRY, Source

H64 = re.compile(r"^[0-9a-f]{64}$")
EMAIL = re.compile(r"(?i)\b[A-Z0-9._%+-]+(?:@|\[at\]|\[@\])[A-Z0-9.-]+(?:\.|\[\.\])[A-Z]{2,}\b")
TEL = re.compile(r"(?<![\w\d])(?:\+\d{1,3}[\s().-]+(?:\d[\s().-]*){8,14}\d|\(\d{3}\)\s*\d{3}-\d{4}|\d{3}[- ]\d{3}[- ]\d{4})(?!\w)")
LOCAL_ADDR = re.compile(r"(?<![\w:])(?:\d{1,3}(?:\.|\[\.\])){3}\d{1,3}(?!\w|\.\d|\[\.\]\d)|(?<![\w:])(?:[0-9a-f]{0,4}:){2,}[0-9a-f:]{0,16}(?![\w:])", re.I)
SECRETS = re.compile(r"(?i)\b(?:password|api[_ -]?key|private[_ -]?key|cookie|access[_ -]?token|bearer|session[_ -]?id)"
                     r"\s*[:=]\s*\S+")
PERSONAL = re.compile(r"(?i)\b(?:ssn|passport|social security number|home address|personal phone|mobile number)"
                      r"\s*[:=]\s*[^\n;]+")
ACCOUNT = re.compile(r"(?i)\b(?:user(?:name)?|account(?:\s+number)?)\s*[:=]\s*[^\s,;]+")
OUTBOUND_DENIED = re.compile(r"(?i)\b(?:doxx?(?:ing)?|home address|phone number|personal e-?mail|find (?:a |the )?person"
                             r"|private (?:account|data|record)|leaked credentials)\b")
RESTRICTED_TLP = re.compile(r"(?i)\bTLP\s*[: -]\s*(?:RED|AMBER(?:\+STRICT)?|GREEN)\b")
ACCESS_PATH = re.compile(r"(?i)/(?:sign[-_]?in|log[-_]?in|register|wp-admin|user|profile|account|private)(?:/|$)")
TRACKING = frozenset(("fbclid", "gclid", "mc_cid", "mc_eid", "ref", "ref_src"))
CASE_TERMS = re.compile(r"(?i)\b(?:cyber|ransomware|malware|data breach|hacker|hacking|botnet|cybercrime|espionage|intrusion"
                        r"|credential|fraud|phishing|vulnerabilit|exploit|digital security|privacy|surveillance)")


def stamp() -> str:
    """Return an ordered, timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def canonical(value: Any) -> bytes:
    """Serialize the versioned representation deterministically."""
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode()


def hash_bytes(value: bytes) -> str:
    """Hash either raw response bytes or canonical projected content."""
    return hashlib.sha256(value).hexdigest()


def text_sha(value: Any) -> str:
    return hash_bytes(canonical(value))


def iso_date(value: Any) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        try:
            moment = parsedate_to_datetime(value)
        except (TypeError, ValueError, OverflowError):
            return None
    if moment.tzinfo is None:
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
            return value
        return None
    return moment.astimezone(timezone.utc).isoformat(timespec="seconds")


def _redact_ip(match: re.Match) -> str:
    raw = match.group()
    try:
        return raw if ipaddress.ip_address(raw.replace("[.]", ".")).is_global else "[redacted IP]"
    except ValueError:
        return raw


def strip_sensitive(text: str) -> str:
    """Project only locally shareable text from sanctioned public endpoints."""
    string = EMAIL.sub("[redacted email]", text)
    string = TEL.sub("[redacted phone]", string)
    string = SECRETS.sub("[redacted secret]", string)
    string = PERSONAL.sub("[redacted personal identifier]", string)
    string = ACCOUNT.sub("[redacted account identifier]", string)
    return LOCAL_ADDR.sub(_redact_ip, string)


def plain(value: Any, cap: int) -> str:
    """Remove markup, embedded content and sensitive fields before caching."""
    if not isinstance(value, str):
        return ""
    text = value[:30_000]
    if "<" in text and ">" in text:
        soup = BeautifulSoup(text, "html.parser")
        for tag in soup(["script", "style", "iframe", "svg", "pre", "code", "form", "noscript"]):
            tag.decompose()
        text = soup.get_text(" ", strip=True)
    text = " ".join(strip_sensitive(text).split())
    return text[:cap].strip()


def outbound_terms(text: str) -> str:
    """Fail closed before explicit outbound search if private signals are present."""
    text = " ".join(text.split())
    if not 3 <= len(text) <= 180 or OUTBOUND_DENIED.search(text):
        raise ValueError("Enter a short public research topic.")
    if strip_sensitive(text) != text or re.search(r"https?://|\\\\|(?:^|\s)[A-Za-z]:\\", text, re.I):
        raise ValueError("Online lookup accepts public topic words only. Detected contact or private identifiers.")
    if (not re.fullmatch(r"[\w\s.,'()-]+", text, re.UNICODE) or LOCAL_ADDR.search(text)
            or re.search(r"(?i)\b[\w-]+\.(?:internal|intranet|local|lan|corp)\b", text)):
        raise ValueError("Online lookup accepts public names and identifiers such as CVE IDs.")
    return text


def canonical_url(url: str, hosts: tuple[str, ...]) -> str:
    parts = urlsplit(url.strip())
    hostname = parts.hostname
    if (parts.scheme != "https" or hostname not in hosts or parts.username or parts.password or parts.port not in (None, 443)
            or "\\" in parts.path or ACCESS_PATH.search(parts.path) or len(url) > 2048):
        raise ValueError("Unapproved public URL.")
    path = parts.path.rstrip("/") or "/"
    pairs = [(key, val) for key, val in parse_qsl(parts.query, keep_blank_values=True)
             if not key.lower().startswith("utm_") and key.lower() not in TRACKING]
    if any(strip_sensitive(value) != value for _, value in pairs):
        raise ValueError("Private parameter in public URL.")
    return urlunsplit(("https", hostname, path, urlencode(sorted(pairs)), ""))


@dataclass(frozen=True)
class PublicDoc:
    """Bounded reported content with source and capture provenance."""

    id: str
    source: str
    source_type: str
    category: str
    credibility: str
    license: str
    terms_url: str
    url: str
    title: str
    text: str
    published_at: str | None
    retrieved_at: str
    payload_sha256: str
    content_sha256: str
    attribution: str
    retention: str
    portable: bool
    revision_url: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


def document(
    source: Source, category: str, url: str, title: Any, text: Any, published: Any,
    captured: str, payload_sha: str, *, revision_url: str | None = None,
) -> PublicDoc | None:
    """Build a provenance-preserving sanitized record, or skip restricted items."""
    if category not in {"incident", "advisory", "vulnerability", "technique", "actor", "news", "report"}:
        raise ValueError("Unknown record category.")
    if any(isinstance(v, str) and RESTRICTED_TLP.search(v) for v in (title, text)):
        return None
    try:
        page = canonical_url(url, source.landing_hosts)
        revision = canonical_url(revision_url, source.landing_hosts) if revision_url else None
    except ValueError:
        return None
    label = plain(title, 255)
    excerpt = plain(text, 1500) if source.retention == "excerpt" else ""
    if not label or not H64.fullmatch(payload_sha):
        return None
    publication = iso_date(published)
    projected = text_sha((page, label, excerpt, publication, revision))
    identity = text_sha((source.name, projected, payload_sha, captured))
    author = source.label
    if source.name == "mitre":
        author = "© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation."
    elif source.name == "wikipedia":
        author = "Wikipedia contributors; source revision linked; plaintext excerpt with possible redactions; CC BY-SA 4.0."
    return PublicDoc(identity, source.name, source.mode, category, source.tier, source.license, source.terms, page,
                     label, excerpt, publication, captured, payload_sha, projected, author, source.retention,
                     source.portability, revision)


def validate_doc(row: dict) -> PublicDoc:
    source = REGISTRY[row["source"]]
    rebuilt = document(source, row["category"], row["url"], row["title"], row["text"],
                       row["published_at"], row["retrieved_at"], row["payload_sha256"], revision_url=row.get("revision_url"))
    if rebuilt is None or rebuilt.to_dict() != row or not iso_date(row["retrieved_at"]):
        raise ValueError("Invalid snapshot document or source policy.")
    return rebuilt


def snapshot(docs: list[PublicDoc], statuses: dict, *, portable: bool = True, created: str | None = None) -> dict:
    content = {"schema": 1, "created_at": created or stamp(), "portable": portable,
               "records": [doc.to_dict() for doc in sorted(docs, key=lambda row: (row.source, row.url, row.id))
                           if not portable or doc.portable],
               "statuses": statuses}
    return {"id": text_sha(content), **content}


def read_snapshot(path: Path, maximum: int = 5000) -> tuple[dict, list[PublicDoc]]:
    if path.stat().st_size > 28 * 1024 * 1024:
        raise ValueError("Snapshot size limit.")
    bundle = json.loads(path.read_text(encoding="utf-8"))
    if (bundle.get("schema") != 1 or bundle.get("id") != text_sha({k: v for k, v in bundle.items() if k != "id"})
            or not isinstance(bundle.get("statuses"), dict) or not isinstance(bundle.get("records"), list)
            or len(bundle["records"]) > maximum or not iso_date(bundle["created_at"])):
        raise ValueError("Snapshot manifest integrity failure.")
    docs = [validate_doc(row) for row in bundle["records"]]
    if bundle["portable"] and any(not row.portable for row in docs):
        raise ValueError("A portable snapshot cannot include restricted source records.")
    return bundle, docs


def write_snapshot(directory: Path, bundle: dict) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / (bundle["id"] + ".json")
    if not path.exists():
        temporary = path.with_suffix(".partial")
        temporary.write_bytes(canonical(bundle) + b"\n")
        temporary.replace(path)
    return path

def json_records(payload, field: str):
    """Stream the first reviewed top-level object array without materializing the feed."""
    import io

    if isinstance(payload, bytes):
        stream = io.TextIOWrapper(io.BytesIO(payload), encoding="utf-8-sig")
        detach = False
    else:
        stream = io.TextIOWrapper(payload, encoding="utf-8-sig")
        detach = True
    expression = re.compile(r'"' + re.escape(field) + r'"\s*:\s*\[')
    decoder, buffer, done = json.JSONDecoder(), stream.read(65_536), False
    try:
        hit = expression.search(buffer)
        if not hit or not buffer.lstrip().startswith("{"):
            raise ValueError("Bulk feed is missing the reviewed object array.")
        buffer = buffer[hit.end():]
        first = True
        while True:
            buffer = buffer.lstrip()
            if not buffer and not done:
                part = stream.read(65_536)
                done = not part
                buffer += part
                continue
            if buffer.startswith("]"):
                return
            if not first:
                if not buffer.startswith(","):
                    raise ValueError("Invalid delimiter in bulk JSON feed.")
                buffer = buffer[1:].lstrip()
            first = False
            while True:
                try:
                    row, end = decoder.raw_decode(buffer.lstrip())
                    buffer = buffer.lstrip()[end:]
                    break
                except json.JSONDecodeError as error:
                    if done or len(buffer) > 6 * 1024 * 1024:
                        raise ValueError("Invalid or oversized row in bulk JSON feed.") from error
                    part = stream.read(65_536)
                    done = not part
                    buffer += part
            if not isinstance(row, dict):
                raise ValueError("Bulk feed record is not an object.")
            yield row
    finally:
        if detach:
            stream.detach()
        else:
            stream.close()
