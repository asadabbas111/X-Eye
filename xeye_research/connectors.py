"""Interchangeable connectors for bounded public feeds and keyless search."""

from __future__ import annotations

import csv
import gzip
import hashlib
import io
import json
import os
import re
import tempfile
from abc import ABC, abstractmethod
from typing import Any
from urllib.parse import quote

from defusedxml import ElementTree
from bs4 import BeautifulSoup

from .config import CISA_CASE_PATHS, DOJ_CASE_PATHS, Source, SOURCES, WIKI_TOPICS
from .db import PublicDB
from .domain import CASE_TERMS, PublicDoc, document, hash_bytes, json_records, outbound_terms, validate_doc
from .http import FetchError, Response, Transport

LIMIT_RSS = 80
CYBER_CASE = re.compile(r"(?i)\b(?:cyber|ransomware|malware|data breach|botnet|hacker|hacking|intrusion|phishing|"
                        r"computer fraud|computer systems|credential theft|online fraud)")
CASE_REFERENCE = re.compile(r"(?i)\b(?:NotPetya|Volt Typhoon|Flax Typhoon|LockBit|CVE-\d{4}-\d{4,})\b")

def _header(headers: dict, key: str) -> str | None:
    return next((value for name, value in headers.items() if name.casefold() == key.casefold()), None)


def _validators(old: Any) -> dict[str, str]:
    headers = {}
    if old and old["etag"]:
        headers["If-None-Match"] = old["etag"]
    if old and old["modified"]:
        headers["If-Modified-Since"] = old["modified"]
    return headers


class Connector(ABC):
    """Shared local search, keyless fetch, parse, disk cache, rate and health contract."""

    def __init__(self, source: Source, db: PublicDB, transport: Transport) -> None:
        self.source, self.db, self.transport = source, db, transport
        self.last_robots = "unknown"

    def search(self, query: str, limit: int = 15) -> list[PublicDoc]:
        """Read bounded candidate matches from this connector's disk cache."""
        words = {word.lower() for word in re.findall(r"[\w-]+", query) if len(word) > 2}
        candidates = []
        for row in self.db.cache_records(self.source.name):
            score = sum(word in (row["title"] + " " + row["text"]).casefold() for word in words)
            if score:
                candidates.append((score, row))
        return [validate_doc(row) for _, row in sorted(candidates, key=lambda item: (-item[0], item[1]["url"]))[:limit]]

    def fetch(self, url: str, validators: dict[str, str]) -> Response:
        """Apply allowlisted keyless transport, robots and per-host pacing."""
        result, self.last_robots = self.transport.fetch(self.source, url, validators)
        return result

    @abstractmethod
    def parse(self, payload: bytes, retrieved: str, digest: str) -> list[PublicDoc]:
        """Project publisher data into redacted, source-licensed documents."""

    def cache(self, url: str, response: Response, digest: str, docs: list[PublicDoc]) -> None:
        """Persist sanitized records and HTTP caching metadata."""
        self.db.save_cache(self.source.name, url, _header(response.headers, "ETag"),
                           _header(response.headers, "Last-Modified"), digest, response.retrieved_at,
                           [doc.to_dict() for doc in docs])

    def rate_limit(self) -> float:
        """Expose the source's lower bound on request spacing."""
        return self.source.min_seconds

    def health_check(self) -> dict:
        """Report last known source health from disk without an HTTP call."""
        return next(row for row in self.db.health()["sources"] if row["source"] == self.source.name)

    def urls(self, query: str | None) -> list[str]:
        return [self.source.url]

    def refresh(self, query: str | None = None) -> tuple[str, int]:
        """Independently refresh each configured endpoint and retain 304 captures."""
        states, count, last_error = set(), 0, None
        pages = self.urls(query)
        if not pages:
            return "no_matching_topic", 0
        for url in pages:
            try:
                old = self.db.cached(self.source.name, url)
                result = self.fetch(url, _validators(old))
                try:
                    if result.status == 304:
                        if old is None:
                            raise FetchError("unavailable", "Conditional response arrived without cached content.")
                        count += len(json.loads(old["records"]))
                        states.add("not_modified")
                        continue
                    docs = self.parse(result.data, result.retrieved_at, result.digest)
                    self.cache(url, result, result.digest, docs)
                    count += len(docs)
                    states.add("ok")
                finally:
                    result.close()
            except (FetchError, ValueError, TypeError, KeyError, UnicodeError, ElementTree.ParseError) as error:
                last_error = error if isinstance(error, FetchError) else FetchError("unavailable", "Unexpected feed format.",
                                                                                    self.last_robots)
                if isinstance(last_error, FetchError) and last_error.state in {"rate_limited", "skipped_auth"}:
                    break
        if last_error and not states:
            raise last_error
        if last_error:
            self.db.status(self.source.name, "partial", last_error.detail, self.last_robots, count)
            return "partial", count
        return ("ok" if "ok" in states else "not_modified"), count

    def make(self, kind: str, url: str, title: Any, text: Any, date: Any, retrieved: str,
             digest: str, *, revision: str | None = None) -> PublicDoc | None:
        return document(self.source, kind, url, title, text, date, retrieved, digest, revision_url=revision)


class MitreConnector(Connector):
    """Active Enterprise technique entries from the official STIX catalog."""

    def parse(self, payload, retrieved, digest):
        docs = []
        for row in json_records(payload, "objects"):
            if row.get("type") != "attack-pattern" or row.get("revoked") or row.get("x_mitre_deprecated"):
                continue
            reference = next((item for item in row.get("external_references", []) if item.get("source_name") == "mitre-attack"
                              and item.get("external_id") and item.get("url")), None)
            if not reference:
                continue
            title = f"{reference['external_id']} {row['name']}"
            text = re.sub(r"\[([^\]]+)\]\([^)]+\)|\(Citation:[^)]+\)",
                          lambda item: item[1] or "", row.get("description", ""))
            record = self.make("technique", reference["url"], title, text[:400], row.get("modified"), retrieved, digest)
            if record:
                docs.append(record)
        return docs[:850]


class KevConnector(Connector):
    """CISA known-exploited vulnerability catalog in JSON or CSV."""

    def urls(self, query):
        return [self.source.url.removesuffix(".json") + ".csv"] if os.getenv("XEYE_KEV_FORMAT") == "csv" else [self.source.url]

    def parse(self, payload, retrieved, digest):
        if payload.lstrip().startswith(b"{"):
            rows = json.loads(payload)["vulnerabilities"]
        else:
            rows = list(csv.DictReader(io.StringIO(payload.decode("utf-8-sig"))))
        docs = []
        for row in rows[:1900]:
            identifier = row.get("cveID", "")
            if not re.fullmatch(r"CVE-\d{4}-\d{4,}", identifier):
                continue
            title = f"{identifier} {row.get('vulnerabilityName', '')}"
            description = f"{row.get('vendorProject', '')} {row.get('product', '')}. {row.get('shortDescription', '')}"
            url = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=" + identifier
            record = self.make("vulnerability", url, title, description[:440], row.get("dateAdded"), retrieved, digest)
            if record:
                docs.append(record)
        return docs


class NvdConnector(Connector):
    """NVD recent JSON 2.0 with publisher .meta verification of expanded bytes."""

    def parse(self, payload, retrieved, digest):
        docs = []
        from heapq import nlargest

        entries = json_records(payload, "vulnerabilities")
        for entry in nlargest(400, entries, key=lambda item: item["cve"].get("lastModified", "")):
            row = entry["cve"]
            identifier = row["id"]
            if not re.fullmatch(r"CVE-\d{4}-\d{4,}", identifier) or row.get("vulnStatus") == "Rejected":
                continue
            text = next((item["value"] for item in row.get("descriptions", []) if item.get("lang") == "en"), "")
            record = self.make("vulnerability", "https://nvd.nist.gov/vuln/detail/" + identifier, identifier,
                               text[:400], row.get("published"), retrieved, digest)
            if record:
                docs.append(record)
        return docs

    def refresh(self, query: str | None = None) -> tuple[str, int]:
        meta = self.source.url
        url = meta.removesuffix(".meta") + ".json.gz"
        prior_meta, prior_data = self.db.cached(self.source.name, meta), self.db.cached(self.source.name, url)
        result = self.fetch(meta, _validators(prior_meta) if prior_data else {})
        if result.status == 304:
            if not prior_data:
                raise FetchError("unavailable", "NVD META returned 304 without a locally verified feed.")
            return "not_modified", len(json.loads(prior_data["records"]))
        fields = dict(line.split(":", 1) for line in result.data.decode("ascii").splitlines() if ":" in line)
        expected, size = fields["sha256"].lower().strip(), int(fields["size"])
        if not re.fullmatch(r"[0-9a-f]{64}", expected) or not 0 < size <= 85 * 1024 * 1024:
            raise FetchError("unavailable", "NVD expanded feed exceeds the configured integrity budget.", self.last_robots)
        if prior_data and prior_data["response_hash"] == expected:
            self.cache(meta, result, hash_bytes(result.data), [])
            return "not_modified", len(json.loads(prior_data["records"]))
        response = self.fetch(url, {})
        raw = io.BytesIO(response.data) if isinstance(response.data, bytes) else response.data
        try:
            with tempfile.SpooledTemporaryFile(max_size=1024 * 1024, mode="w+b", dir=self.db.options.root) as decoded:
                digest, total = hashlib.sha256(), 0
                try:
                    with gzip.GzipFile(fileobj=raw, mode="rb") as stream:
                        while chunk := stream.read(65_536):
                            total += len(chunk)
                            if total > size:
                                raise FetchError("unavailable", "NVD expanded length exceeded META.", self.last_robots)
                            digest.update(chunk)
                            decoded.write(chunk)
                except (OSError, EOFError) as error:
                    raise FetchError("unavailable", "NVD gzip feed could not be decoded.", self.last_robots) from error
                if total != size or digest.hexdigest() != expected:
                    raise FetchError("unavailable", "NVD feed failed the publisher SHA-256 or size check.", self.last_robots)
                decoded.seek(0)
                records = self.parse(decoded, response.retrieved_at, expected)
        finally:
            response.close()
        self.cache(url, response, expected, records)
        self.cache(meta, result, hash_bytes(result.data), [])
        return "ok", len(records)


class RssConnector(Connector):
    """RSS 2, RDF/RSS 1, and Atom public headline metadata."""

    def parse(self, payload, retrieved, digest):
        xml = ElementTree.fromstring(payload)
        if xml.tag.rsplit("}", 1)[-1].lower() not in {"rss", "feed", "rdf"}:
            raise ValueError("Unexpected feed root")
        docs = []
        for entry in xml.iter():
            tag = entry.tag.rsplit("}", 1)[-1]
            if tag not in {"item", "entry"}:
                continue
            values: dict[str, str] = {}
            for child in entry:
                key = child.tag.rsplit("}", 1)[-1]
                if key == "link":
                    if child.get("rel", "alternate") == "alternate":
                        values.setdefault("link", child.get("href") or child.text or "")
                elif child.text:
                    values.setdefault(key, child.text)
            label = values.get("title", "")
            description = values.get("description", values.get("summary", ""))
            relevant = CASE_TERMS.search(label + " " + description)
            if self.source.name in {"fbi", "doj"} and not CYBER_CASE.search(label + " " + description):
                continue
            if self.source.name in {"eff", "ncsc"} and not relevant:
                continue
            category = "incident" if self.source.name in {"fbi", "doj"} else "news" if self.source.name == "eff" else "advisory"
            record = self.make(category, values.get("link", ""), label, description,
                               values.get("pubDate", values.get("published", values.get("updated", values.get("date")))),
                               retrieved, digest)
            if record:
                docs.append(record)
                if len(docs) >= LIMIT_RSS:
                    break
        return docs


class MispConnector(Connector):
    """MISP Galaxy CC0 public aliases and defensive actor descriptions."""

    def parse(self, payload, retrieved, digest):
        docs = []
        for row in json.loads(payload)["values"][:800]:
            name = row.get("value", "").strip()
            identifier = row.get("uuid", "")
            if not name or not re.fullmatch(r"[a-f0-9-]{36}", identifier):
                continue
            aliases = row.get("meta", {}).get("synonyms", []) or []
            alias_text = ", ".join(str(value) for value in aliases[:16])
            # Use an individual, stable public record URL as the canonical item key.
            url = "https://github.com/MISP/misp-galaxy/blob/main/clusters/threat-actor.json?cluster=" + identifier
            text = f"{row.get('description', '')[:430]} Public aliases: {alias_text[:300]}"
            record = self.make("actor", url, name, text, None, retrieved, digest)
            if record:
                docs.append(record)
        return docs


class PublicAdvisoryConnector(Connector):
    """Read title and a bounded summary from a fixed set of agency advisories."""

    def urls(self, query):
        paths = DOJ_CASE_PATHS if self.source.name == "doj_cases" else CISA_CASE_PATHS
        return ["https://" + self.source.host + path for path in paths]

    def parse(self, payload, retrieved, digest):
        soup = BeautifulSoup(payload, "html.parser")
        canonical = soup.find("link", rel="canonical")
        if not canonical or not canonical.get("href"):
            raise ValueError("Missing canonical advisory URL")
        url = str(canonical["href"])
        if not url.startswith("https://" + self.source.host + "/"):
            return []
        header = soup.select_one("h1")
        title = header.get_text(" ", strip=True) if header else ""
        field = soup.find("meta", attrs={"name": "description"})
        body = str(field.get("content", "")) if field else ""
        main = soup.select_one("main")
        if main is not None:
            for heading in main.find_all(["h2", "h3", "h4"]):
                if heading.get_text(" ", strip=True).casefold() == "summary":
                    paragraph = heading.find_next("p")
                    if paragraph and paragraph in main.descendants:
                        body = paragraph.get_text(" ", strip=True)
                    break
        if self.source.name == "doj_cases":
            paragraphs = [element.get_text(" ", strip=True) for element in
                          soup.select(".field--name-body p, .field-name-body p")[:8]]
            paragraphs = [line for line in paragraphs if len(line) > 50]
            if paragraphs:
                selected = next((line for line in paragraphs if CASE_REFERENCE.search(line)), paragraphs[0])
                body = selected[:500]
        stamp_field = soup.find("meta", property="article:published_time")
        date = stamp_field.get("content") if stamp_field else None
        time_field = soup.select_one("time[datetime]")
        if not date and time_field:
            date = time_field.get("datetime")
        unique = self.make("incident" if self.source.name == "doj_cases" else "report", url,
                           title, body[:500], date,
                           retrieved, digest)
        return [unique] if unique else []


class WikiConnector(Connector):
    """Only reviewed main-namespace Wikipedia articles and Wikidata entity pages."""

    def urls(self, query):
        request = outbound_terms(query).casefold() if query else ""
        result = []
        for aliases, article, entity in WIKI_TOPICS:
            if request and not any(alias in request for alias in aliases):
                continue
            if self.source.mode == "wiki":
                result.append("https://en.wikipedia.org/wiki/" + quote(article, safe="()"))
            elif entity:
                result.append("https://www.wikidata.org/wiki/" + entity)
        return result

    def parse(self, payload, retrieved, digest):
        soup = BeautifulSoup(payload, "html.parser")
        canonical = soup.find("link", rel="canonical")
        heading = soup.select_one("#firstHeading, h1")
        if not canonical or not canonical.get("href") or not heading:
            raise ValueError("Unusable Wikimedia page.")
        url = str(canonical["href"])
        title = heading.get_text(" ", strip=True)
        revision_url = None
        if self.source.mode == "wiki":
            lead = [node.get_text(" ", strip=True) for node in soup.select(
                ".mw-parser-output > p, section[data-mw-section-id='0'] > p"
            )[:6] if node.get_text(strip=True)]
            text = " ".join(lead)[:650]
            revision = re.search(rb'"wgRevisionId":(\d+)', payload)
            if revision:
                revision_url = "https://en.wikipedia.org/wiki/Special:PermanentLink/" + revision[1].decode("ascii")
            category = "report"
        else:
            label = soup.select_one(".wikibase-title-label")
            title = label.get_text(" ", strip=True) if label else title
            description = soup.select_one(".wikibase-entitytermsview-heading-description")
            text = description.get_text(" ", strip=True) if description else ""
            aliases = [element.get_text(" ", strip=True) for element in soup.select(
                ".wikibase-entitytermsview-aliases-alias"
            )[:12]]
            category = "actor" if re.search(r"(?i)\b(group|collective|gang|actor)\b", text) else "report"
            if aliases:
                text += " Aliases: " + ", ".join(aliases)
        if not CASE_TERMS.search(title + " " + text):
            return []
        record = self.make(category, url, title, text, None, retrieved, digest, revision=revision_url)
        return [record] if record else []


def connectors(db: PublicDB, transport: Transport) -> list[Connector]:
    """Register one typed connector for each configured source."""
    classes = {"stix": MitreConnector, "catalog": KevConnector, "bulk": NvdConnector, "rss": RssConnector,
               "repository": MispConnector, "reports": PublicAdvisoryConnector, "wiki": WikiConnector, "entity": WikiConnector}
    return [classes[source.mode](source, db, transport) for source in SOURCES]
