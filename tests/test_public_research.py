"""Offline replay of public collection, hybrid retrieval and custody integration."""

from __future__ import annotations

import gzip
import json
import socket
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from xeye.worker import Worker
from xeye_ai.service import AnalysisWorker
from xeye_research.collector import Collector
from xeye_research.config import CISA_CASE_PATHS, Config, REGISTRY
from xeye_research.db import PublicDB
from xeye_research.domain import document, hash_bytes, outbound_terms, read_snapshot, snapshot, stamp, write_snapshot
from xeye_research.search import HybridSearch, case_brief

FIXTURE = json.loads((Path(__file__).parent / "fixtures/public_sources.json").read_text(encoding="utf-8"))


def test_case_brief_uses_exact_source_sentences():
    overview = "The university reported a breach in its student records system."
    impact = "The outage affected student services for two days."
    response = "The university notified students and restored service on Monday."
    brief = case_brief(" ".join((overview, impact, response)))
    assert [part["excerpt"] for part in brief] == [overview, impact, response]
    assert case_brief(overview) == [{"label": "What was reported", "excerpt": overview}]


class RecordedResponse:
    """Minimal requests-compatible object for recorded response replay."""

    def __init__(self, code, body=b"", headers=None):
        self.status_code = code
        self.body = body if isinstance(body, bytes) else body.encode()
        self.headers = headers or {}

    def __enter__(self):
        return self

    def __exit__(self, *unused):
        return False

    def iter_content(self, chunk_size):
        for offset in range(0, len(self.body), chunk_size):
            yield self.body[offset:offset + chunk_size]


class Replay:
    def __init__(self, payloads=None):
        self.calls = []
        self.responses = payloads or {}

    def __call__(self, url, headers, **options):
        self.calls.append((url, headers))
        if url in self.responses:
            response = self.responses[url]
        elif url.endswith("/robots.txt"):
            response = RecordedResponse(200, FIXTURE["robots"])
        else:
            return RecordedResponse(404)
        if response.headers.get("ETag") and headers.get("If-None-Match") == response.headers["ETag"]:
            return RecordedResponse(304)
        return response


def _json(value):
    return json.dumps(value).encode()


def _install_case_capture(collector, replay):
    for route in CISA_CASE_PATHS:
        replay.responses["https://www.cisa.gov" + route] = RecordedResponse(
            200, FIXTURE["report"] if route.endswith("158a") else FIXTURE["restricted_report"],
        )
    replay.responses[REGISTRY["cisa_rss"].url] = RecordedResponse(200, FIXTURE["rss"], {"ETag": '"cisa-fixture"'})
    replay.responses[REGISTRY["fbi"].url] = RecordedResponse(401, headers={"WWW-Authenticate": 'Basic realm="test"'})
    replay.responses[REGISTRY["doj"].url] = RecordedResponse(429, headers={"Retry-After": "120"})
    replay.responses[REGISTRY["kev"].url] = RecordedResponse(200, _json(FIXTURE["kev"]), {"ETag": '"kev-fixture"'})
    replay.responses[REGISTRY["cert_eu"].url] = RecordedResponse(200, FIXTURE["atom"])
    replay.responses[REGISTRY["mitre"].url] = RecordedResponse(200, _json(FIXTURE["mitre"]))
    replay.responses[REGISTRY["misp"].url] = RecordedResponse(200, _json(FIXTURE["misp"]))
    nvd = _json(FIXTURE["nvd"])
    meta = REGISTRY["nvd"].url
    replay.responses[meta] = RecordedResponse(200, f"size:{len(nvd)}\nsha256:{hash_bytes(nvd)}\n")
    replay.responses[meta.removesuffix(".meta") + ".json.gz"] = RecordedResponse(200, gzip.compress(nvd))
    collector.transport._pace = lambda *unused: None


def test_replayed_collection_independent_sources_and_etag(tmp_path):
    replay = Replay()
    collector = Collector(Config(tmp_path), replay, sleeper=lambda seconds: None)
    _install_case_capture(collector, replay)
    package, path = collector.refresh()
    manifest, rows = read_snapshot(path)
    assert manifest["id"] == package["id"]
    assert package["statuses"]["fbi"]["state"] == "skipped_auth"
    assert package["statuses"]["doj"]["state"] == "rate_limited"
    assert package["statuses"]["cisco"]["state"] == "skipped_license"
    assert package["statuses"]["wikipedia"]["state"] == "skipped_contact"
    assert {r.source for r in rows} >= {"kev", "nvd", "mitre", "misp", "cisa_cases", "cert_eu"}
    assert "analyst@example.net" not in path.read_text(encoding="utf-8")
    assert "10.0.0.15" not in path.read_text(encoding="utf-8")
    assert "Restricted ransomware" not in path.read_text(encoding="utf-8")
    assert all(r.payload_sha256 and r.content_sha256 and r.retrieved_at for r in rows)
    collector.refresh(selected={"cisa_rss", "kev", "nvd"})
    assert any(headers.get("If-None-Match") == '"kev-fixture"' for _, headers in replay.calls)
    assert collector.db.health()["sources"][1]["state"] == "not_modified"
    with collector.db.connect() as db:
        requests = db.execute("SELECT host_path,query_sha256,state FROM request_log").fetchall()
        assert any(row["query_sha256"] for row in requests)
        assert all("?" not in row["host_path"] for row in requests)
        with pytest.raises(Exception, match="append-only"):
            db.execute("DELETE FROM request_log")


def test_robots_and_redirect_policy(tmp_path):
    source = REGISTRY["eff"]
    denied = Replay({"https://www.eff.org/robots.txt": RecordedResponse(200, "User-agent: *\nDisallow: /rss/\n")})
    service = Collector(Config(tmp_path / "a"), denied, sleeper=lambda seconds: None)
    bundle, _ = service.refresh(selected={"eff"})
    assert bundle["statuses"]["eff"]["robots"] == "disallowed"
    assert all(url != source.url for url, _ in denied.calls)
    redirected = Replay({source.url: RecordedResponse(302, headers={"Location": "https://example.org/login"})})
    service = Collector(Config(tmp_path / "b"), redirected, sleeper=lambda seconds: None)
    service.transport._pace = lambda *unused: None
    bundle, _ = service.refresh(selected={"eff"})
    assert bundle["statuses"]["eff"]["state"] == "blocked"
    assert all("example.org" not in url for url, _ in redirected.calls)
    wiki = REGISTRY["wikipedia"]
    article = "https://en.wikipedia.org/wiki/LockBit"
    refused = Replay({
        "https://en.wikipedia.org/robots.txt": RecordedResponse(200, "User-agent: *\nDisallow: /wiki/LockBit\n"),
        wiki.url: RecordedResponse(302, headers={"Location": article}),
    })
    service = Collector(Config(tmp_path / "c", contact="research@example.org"), refused, sleeper=lambda seconds: None)
    service.transport._pace = lambda *unused: None
    bundle, _ = service.refresh("WannaCry ransomware", {"wikipedia"})
    assert bundle["statuses"]["wikipedia"]["robots"] == "disallowed"
    assert all(url != article for url, _ in refused.calls)


def test_wiki_and_alias_scope_and_robots(tmp_path):
    replay = Replay()
    collector = Collector(Config(tmp_path, contact="research@example.org"), replay, sleeper=lambda seconds: None)
    collector.transport._pace = lambda *unused: None
    by_source = {connector.source.name: connector for connector in collector.sources}
    topic = "WannaCry ransomware attack"
    wiki = by_source["wikipedia"].urls(topic)[0]
    wd = by_source["wikidata"].urls(topic)[0]
    replay.responses[wiki] = RecordedResponse(200,
        f'<link rel="canonical" href="{wiki}"><h1 id="firstHeading">WannaCry ransomware attack</h1>'
        '<main class="mw-parser-output"><p>A ransomware incident described in public reporting.</p></main>'
        '<script>example={"wgRevisionId":112233};</script>')
    replay.responses[wd] = RecordedResponse(200,
        f'<link rel="canonical" href="{wd}"><h1 id="firstHeading">WannaCry (Q29908721)</h1>'
        '<span class="wikibase-title-label">WannaCry</span>'
        '<div class="wikibase-entitytermsview-heading-description">ransomware</div>'
        '<span class="wikibase-entitytermsview-aliases-alias">WannaCrypt</span>')
    result, path = collector.refresh(topic, {"wikipedia", "wikidata"})
    _, docs = read_snapshot(path)
    assert len(docs) == 2 and "Aliases: WannaCrypt" in next(x.text for x in docs if x.source == "wikidata")
    assert next(x for x in docs if x.source == "wikipedia").revision_url.endswith("112233")
    assert all("Authorization" not in headers for _, headers in replay.calls)
    with pytest.raises(ValueError):
        collector.refresh("Find analyst@example.org", {"wikipedia"})
    with pytest.raises(ValueError):
        outbound_terms("Incident at 10.0.0.7")


def test_nvd_failed_publisher_digest_keeps_previous_verified_snapshot(tmp_path):
    replay = Replay()
    collector = Collector(Config(tmp_path), replay, sleeper=lambda seconds: None)
    _install_case_capture(collector, replay)
    first, _ = collector.refresh(selected={"nvd"})
    source = REGISTRY["nvd"].url
    nvd = _json(FIXTURE["nvd"])
    replay.responses[source] = RecordedResponse(200, f"size:{len(nvd)}\nsha256:{'0' * 64}\n")
    degraded, _ = collector.refresh(selected={"nvd"})
    assert degraded["statuses"]["nvd"]["state"] == "unavailable"
    assert first["records"] == degraded["records"]


def _case_package(root: Path):
    actual = stamp()
    source = REGISTRY["cisa_cases"]
    docs = [
        document(source, "report", "https://www.cisa.gov" + CISA_CASE_PATHS[0],
                 "CL0P ransomware investigation and MOVEit Transfer breach",
                 "A public agency report recorded MOVEit Transfer exploitation reference CVE-2023-34362.",
                 "2023-06-07", actual, "1" * 64),
        document(source, "report", "https://www.cisa.gov" + CISA_CASE_PATHS[1],
                 "LockBit ransomware investigation advisory",
                 "A public agency report describes LockBit ransomware trends and victim reporting.",
                 "2023-03-16", actual, "2" * 64),
        document(REGISTRY["kev"], "vulnerability", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?cve=CVE-2023-34362",
                 "MOVEit Transfer CVE-2023-34362", "Catalog entry for MOVEit Transfer.", "2023-06-02", actual, "3" * 64),
    ]
    return write_snapshot(root, snapshot([doc for doc in docs if doc], {}))


def test_hybrid_findings_import_and_verification(system, tmp_path, monkeypatch):
    client, store, case_id, users, headers = system
    source = PublicDB(Config(store.settings.root.parent / "public-research"))
    index = HybridSearch(source)
    capture = _case_package(tmp_path / "portable")
    package_id, count = index.index(capture)
    assert count == 3 and index.index(capture) == (package_id, count)

    def blocked(*args, **kwargs):
        raise AssertionError("The offline workbench attempted network access")

    monkeypatch.setattr(socket, "getaddrinfo", blocked)
    request = {"query": "Investigate the MOVEit file transfer ransomware breach"}
    result = client.post("/api/research/search", json=request, headers=headers["admin"])
    assert result.status_code == 200, result.text
    body = result.json()
    top = body["items"][0]
    assert "MOVEit" in top["title"] and top["credibility"] == "official"
    assert any(row["normalized"] == "CVE-2023-34362" and row["content_sha256"] == top["content_sha256"]
               for row in top["indicators"])
    assert client.post("/api/research/import", json={"case_id": case_id, "document_id": top["id"]},
                       headers=headers["outside"]).status_code == 404
    attach = client.post("/api/research/import", json={"case_id": case_id, "document_id": top["id"]}, headers=headers["admin"])
    assert attach.status_code == 202, attach.text
    assert Worker(store).process_one()
    assert client.post("/api/research/import", json={"case_id": case_id, "document_id": top["id"]},
                       headers=headers["admin"]).json()["existing"]
    facts = client.get(f"/api/cases/{case_id}/artifacts", headers=headers["admin"]).json()["items"]
    assert facts and all(row["public_source"]["source_url"] == top["url"] and row["public_source"]["snapshot_id"] == package_id
                         for row in facts)
    ai_worker = AnalysisWorker(store)
    assert ai_worker.process_one()
    history = client.get(f"/api/cases/{case_id}/ai", headers=headers["admin"]).json()["items"]
    ai = client.get("/api/ai/runs/" + history[0]["id"], headers=headers["admin"]).json()
    assert ai["status"] == "succeeded", ai
    assert any(claim.get("label") == "VULNERABILITY" for claim in ai["result"]["claims"])
    assert all(cite["public_source"]["source_url"] == top["url"] for claim in ai["result"]["claims"] for cite in claim["citations"])


def test_live_is_opt_in_and_protects_public_query(system, monkeypatch):
    client, store, case_id, users, headers = system
    query = {"public_topic": "WannaCry ransomware", "confirmed": True}
    assert client.post("/api/research/live", json=query, headers=headers["admin"]).status_code == 409
    monkeypatch.setenv("XEYE_RESEARCH_LIVE", "1")
    assert client.post("/api/research/live", json={**query, "confirmed": False}, headers=headers["admin"]).status_code == 422
    assert client.post("/api/research/live", json={**query, "public_topic": "find admin@example.org"},
                       headers=headers["admin"]).status_code == 422
    active = client.post("/api/research/live", json=query, headers=headers["admin"])
    assert active.status_code == 202, active.text
    route = "/api/research/live/" + active.json()["id"]
    assert client.get(route, headers=headers["outside"]).status_code == 404
    assert client.get(route, headers=headers["admin"]).json()["status"] == "queued"


def test_snapshot_tamper_refused(tmp_path):
    path = _case_package(tmp_path)
    data = json.loads(path.read_text())
    data["records"][0]["title"] = "altered"
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ValueError, match="manifest"):
        read_snapshot(path)


def test_scheduled_refresh_survives_worker_restart(tmp_path):
    key = Config(tmp_path)
    first = PublicDB(key)
    first.initialize()
    assert first.schedule(3600)
    reserved = first.claim()
    assert reserved["query"] is None
    with first.connect(write=True) as conn:
        conn.execute("UPDATE refresh_requests SET lease_until=0 WHERE id=?", (reserved["id"],))
    replacement = PublicDB(key)
    assert not replacement.schedule(3600)
    recovered = replacement.claim()
    assert recovered["id"] == reserved["id"] and recovered["lease_token"] != reserved["lease_token"]
