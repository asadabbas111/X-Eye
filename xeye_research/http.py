"""Fail-closed HTTP transport for fixed, authenticated-free public endpoints."""

from __future__ import annotations

import time
import hashlib
import tempfile
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
from typing import BinaryIO, Callable
from urllib.parse import quote, urljoin, urlsplit

import requests
from protego import Protego

from .config import CISA_CASE_PATHS, DOJ_CASE_PATHS, Source, WIKI_TOPICS
from .db import PublicDB
from .domain import stamp

REDIRECT = frozenset((301, 302, 303, 307, 308))


class FetchError(Exception):
    """Transport result safe to show in a per-source status panel."""

    def __init__(self, state: str, detail: str, robots: str = "unknown") -> None:
        self.state, self.detail, self.robots = state, detail, robots
        super().__init__(detail)


@dataclass(frozen=True)
class Response:
    status: int
    data: bytes | BinaryIO
    headers: dict[str, str]
    retrieved_at: str
    digest: str = ""

    def close(self) -> None:
        if not isinstance(self.data, bytes):
            self.data.close()


def _retry_after(value: str | None) -> float:
    if not value:
        return 60.0
    try:
        return max(1.0, min(float(value), 86400.0))
    except ValueError:
        try:
            return max(1.0, min(parsedate_to_datetime(value).timestamp() - time.time(), 86400.0))
        except (ValueError, TypeError, OverflowError):
            return 60.0


class Transport:
    """One explicit collector client with allowlists, robots and domain pacing."""

    def __init__(self, db: PublicDB, agent: Callable | None = None, sleeper: Callable = time.sleep) -> None:
        self.db = db
        self.sleeper = sleeper
        self.session = None if agent else requests.Session()
        if self.session is not None:
            self.session.trust_env = False
        self.get = agent if agent else self.session.get

    def _allow(self, source: Source, url: str, robots: bool = False) -> None:
        link, origin = urlsplit(url), urlsplit(source.url)
        paths = {origin.path}
        if source.mode == "bulk":
            paths.add(origin.path.removesuffix(".meta") + ".json.gz")
        if source.mode == "reports":
            paths.update(DOJ_CASE_PATHS if source.name == "doj_cases" else CISA_CASE_PATHS)
        if source.mode == "catalog":
            paths.add(origin.path.removesuffix(".json") + ".csv")
        if source.mode == "wiki":
            paths.update("/wiki/" + quote(title, safe="()") for _, title, _ in WIKI_TOPICS)
        if source.mode == "entity":
            paths.update("/wiki/" + qid for _, _, qid in WIKI_TOPICS if qid)
        if robots:
            paths = {"/robots.txt"}
        if (link.scheme != "https" or link.netloc != origin.netloc or link.username or link.password
                or link.fragment or link.path not in paths
                or (link.query and (robots or link.query != origin.query))):
            self.db.request(source.name, source.url, "blocked_endpoint")
            raise FetchError("blocked", "Endpoint outside the reviewed source policy.")

    def _pace(self, host: str, seconds: float, source: Source, url: str) -> None:
        now = time.time()
        with self.db.connect(write=True) as db:
            prior = db.execute("SELECT next_at FROM domain_clock WHERE host=?", (host,)).fetchone()
            slot = max(now, prior["next_at"]) if prior else now
            if slot - now <= 12:
                db.execute("INSERT OR REPLACE INTO domain_clock VALUES(?,?)", (host, slot + seconds))
        if slot - now > 12:
            self.db.request(source.name, url, "deferred")
            raise FetchError("rate_limited", "Domain is cooling down.")
        if slot > now:
            self.sleeper(slot - now)

    def _throttle(self, host: str, delay: float) -> None:
        with self.db.connect(write=True) as db:
            db.execute("""INSERT INTO domain_clock VALUES(?,?) ON CONFLICT(host) DO UPDATE SET
                          next_at=max(next_at,excluded.next_at)""", (host, time.time() + delay))

    def _request(
        self, source: Source, url: str, validators: dict[str, str], limit: int,
        robots: bool, delay: float,
    ) -> Response:
        for _ in range(3):
            self._allow(source, url, robots)
            self._pace(source.host, delay, source, url)
            headers = {"User-Agent": self.db.options.user_agent,
                       "Accept": "text/plain,*/*;q=0.2" if robots else "application/json, application/xml, text/xml, */*;q=0.5",
                       **validators}
            self.db.request(source.name, url, "attempt")
            try:
                if self.session is not None:
                    self.session.cookies.clear()
                with self.get(url, headers=headers, stream=True, allow_redirects=False, timeout=(7, 18)) as raw:
                    status = raw.status_code
                    self.db.request(source.name, url, "response", status)
                    if status in REDIRECT:
                        target = raw.headers.get("Location", "")
                        if not target:
                            raise FetchError("blocked", "Redirect without a destination.")
                        url = urljoin(url, target)
                        self._allow(source, url, robots)
                        if not robots:
                            _, delay = self._robots(source, url)
                        continue
                    if status == 429:
                        self._throttle(source.host, _retry_after(raw.headers.get("Retry-After")))
                        raise FetchError("rate_limited", "HTTP 429. Retry-After recorded.")
                    if status == 503 and raw.headers.get("Retry-After"):
                        self._throttle(source.host, _retry_after(raw.headers.get("Retry-After")))
                        raise FetchError("rate_limited", "HTTP 503. Retry-After recorded.")
                    if status in (401, 407) or raw.headers.get("WWW-Authenticate"):
                        raise FetchError("skipped_auth", "Endpoint requests authentication.")
                    if status in (403, 451):
                        raise FetchError("blocked", f"HTTP {status}. Access was declined.")
                    if status == 304 or (robots and status in (404, 410)):
                        return Response(status, b"", dict(raw.headers), stamp())
                    if status != 200:
                        raise FetchError("unavailable", f"HTTP {status}.")
                    advertised = raw.headers.get("Content-Length", "")
                    if advertised.isdigit() and int(advertised) > limit:
                        raise FetchError("unavailable", "Response exceeds the source byte budget.")
                    bulk = source.mode in {"stix", "bulk"} and not robots and not urlsplit(url).path.endswith(".meta")
                    data = tempfile.SpooledTemporaryFile(max_size=1024 * 1024, mode="w+b", dir=self.db.options.root) if bulk else bytearray()
                    started = time.monotonic()
                    digest, size = hashlib.sha256(), 0
                    try:
                        for chunk in raw.iter_content(chunk_size=65_536):
                            size += len(chunk)
                            if size > limit or time.monotonic() - started > 90:
                                raise FetchError("unavailable", "Response exceeded the byte or wall-clock budget.")
                            digest.update(chunk)
                            if bulk:
                                data.write(chunk)
                            else:
                                data.extend(chunk)
                        if bulk:
                            data.seek(0)
                        return Response(status, data if bulk else bytes(data), dict(raw.headers), stamp(), digest.hexdigest())
                    except BaseException:
                        if bulk:
                            data.close()
                        raise
            except requests.RequestException as error:
                self.db.request(source.name, url, type(error).__name__)
                raise FetchError("unavailable", type(error).__name__) from error
        raise FetchError("blocked", "Redirect limit.")

    def _robots(self, source: Source, url: str) -> tuple[str, float]:
        with self.db.connect() as db:
            held = db.execute("SELECT rules,until FROM robots WHERE host=?", (source.host,)).fetchone()
        robots_url = "https://" + source.host + "/robots.txt"
        if not held or held["until"] <= time.time():
            try:
                result = self._request(source, robots_url, {}, 500 * 1024, True, source.min_seconds)
            except FetchError as error:
                self.db.request(source.name, url, "robots_unavailable")
                if error.state in {"skipped_auth", "rate_limited"}:
                    raise FetchError(error.state, "Robots policy unavailable. " + error.detail, "unavailable")
                raise FetchError("blocked", "Robots policy could not be established.", "unavailable") from error
            rules = result.data.decode("utf-8-sig", "replace")
            if result.status == 200 and rules.lstrip().startswith("<"):
                raise FetchError("blocked", "The robots response is not a policy file.", "unavailable")
            mode = "absent_404" if result.status in (404, 410) else "allowed"
            with self.db.connect(write=True) as db:
                db.execute("INSERT OR REPLACE INTO robots VALUES(?,?,?)",
                           (source.host, mode + "\n" + rules, time.time() + 12 * 3600))
        else:
            mode, rules = held["rules"].split("\n", 1)
        parser = Protego.parse(rules)
        if not parser.can_fetch(url, "X-Eye-Research"):
            self.db.request(source.name, url, "robots_disallow")
            raise FetchError("blocked", "robots.txt disallows this route.", "disallowed")
        wait = parser.crawl_delay("X-Eye-Research") or 0
        request_rate = parser.request_rate("X-Eye-Research")
        rate_wait = request_rate.seconds / request_rate.requests if request_rate and request_rate.requests else 0
        return mode, max(source.min_seconds, float(wait), rate_wait)

    def fetch(self, source: Source, url: str, validators: dict[str, str]) -> tuple[Response, str]:
        """Fetch only a reviewed route after establishing the host's robots policy."""
        self._allow(source, url)
        mode, delay = self._robots(source, url)
        try:
            return self._request(source, url, validators, source.max_bytes, False, delay), mode
        except FetchError as error:
            if error.robots == "unknown":
                error.robots = mode
            raise
