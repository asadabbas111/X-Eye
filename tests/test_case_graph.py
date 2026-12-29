"""Offline graph acceptance tests and optional loopback PostgreSQL parity."""

from __future__ import annotations

import json
import os
from dataclasses import replace
from pathlib import Path

import pytest

from xeye.store import verify_ledger
from xeye.worker import Worker as ExtractionWorker
from xeye_graph.db import GraphDB
from xeye_graph.domain import Item, Profile
from xeye_graph.queries import Filters, GraphView
from xeye_graph.service import Correlator
from xeye_graph.signals import Rules, features
from xeye_graph.synthetic import network
from xeye_graph.train import fit
from xeye_graph.worker import Worker
from xeye_research.config import Config
from xeye_research.db import PublicDB


def item(kind, value, source):
    return Item(kind, value, {"evidence_id": source, "sha256": source * 64, "filename": f"{source}.txt",
                              "location": {"line": 1}, "method": "fixture"})


def profile(identity, items):
    return Profile(identity, identity, "uploaded", "2026-01-10",
                   [item("evidence", identity, identity), *[item(kind, value, identity) for kind, value in items]])


def test_graph_displays_visible_cases_when_no_links_exist(tmp_path):
    graph = GraphDB(tmp_path / "graph.sqlite")
    graph.initialize()
    Correlator(graph, public_rarity=False).update([profile("a", []), profile("b", [])])
    view = GraphView(graph, {"a"})
    page = view.page(Filters())
    assert [node["id"] for node in page["nodes"]] == ["a"]
    assert page["edges"] == []
    assert view.page(Filters(), after="a")["nodes"] == []


def test_explainable_similarity_signals():
    left = profile("a", [("ip", "8.8.8.8"), ("domain", "google.com"), ("domain", "payrollsync.net"),
                         ("domain", "loginportal.net"), ("username", "forensic_user"), ("ttp", "T1486"),
                         ("geo", "GB"), ("point", "51.5,-0.12"), ("time", "2026-01-10")])
    right = profile("b", [("ip", "8.8.8.8"), ("domain", "google.com"), ("domain", "payro1lsync.net"),
                          ("domain", "loginprotal.net"), ("username", "forenslc_user"), ("ttp", "T1486"),
                          ("geo", "GB"), ("point", "51.51,-0.12"), ("time", "2026-01-13")])
    vector, reasons = features(left, right, Rules(), {})
    assert vector["exact"] == 0
    assert vector["domain"] > 0 and vector["username"] > .9
    assert vector["ttp"] == 1 and vector["geo"] == 1
    assert vector["time"] > .8
    assert any("km apart" in entry["method"] for entry in reasons["geo"])
    assert all(
        observation["citation"]["location"] == {"line": 1}
        for entries in reasons.values() for entry in entries for observation in (entry["left"], entry["right"])
    )
    assert set(reasons) >= {"domain", "username", "ttp", "geo", "time"}
    unicode_case = profile("b", [("domain", "pаyrollsync.net")])  # Cyrillic 'а'.
    assert features(left, unicode_case, Rules(), {})[1]["domain"][0]["method"] == "Unicode confusable skeleton"
    other = profile("b", [("ip", "8.8.8.8"), ("domain", "google.com")])
    assert not features(left, other, Rules(), {})[1]


@pytest.mark.parametrize("backend", ["sqlite", "postgres"])
def test_planted_links_incremental_queries_and_review(tmp_path, backend):
    dsn = os.getenv("XEYE_TEST_GRAPH_DSN", "") if backend == "postgres" else ""
    if backend == "postgres" and not dsn:
        pytest.skip("Set a dedicated loopback PostgreSQL database for the backend parity test")
    graph = GraphDB(tmp_path / "graph.sqlite", dsn)
    graph.initialize()
    profiles, planted = network(200, seed=110)
    engine = Correlator(graph, public_rarity=False)
    update = engine.update(profiles)
    assert update["updated"] == len(profiles)
    view = GraphView(graph, None)
    page = view.page(Filters(), limit=1000)
    result = {edge["id"] for edge in page["edges"]}
    assert planted == result
    relation = view.edge(page["edges"][0]["id"], "examiner")
    assert relation["classification"] == "INFERENCE" and relation["contributions"]
    assert all(evidence["left"]["citation"]["sha256"] for group in relation["contributions"] for evidence in group["items"])
    assert view.path(relation["source"], relation["target"], Filters(), "strongest")["hops"] == 1
    assert view.path(relation["source"], relation["target"], Filters(), "shortest")["hops"] == 1
    analytics = view.analyze(Filters())
    assert len(analytics["assignments"]) == 2 * len(planted)
    assert all(cluster["kind"] == "Campaign" for cluster in analytics["campaigns"])
    assert all(indicator["label"] != "8.8.8.8" for indicator in analytics["indicator_centrality"])
    assert view.expand(relation["source"], "", 2, "")["edges"]
    assert view.export([relation["id"]])[0]["contributions"]
    assert engine.review(relation["id"], "examiner", "confirm", "0" * 64) is None
    engine.review(relation["id"], "examiner", "confirm", relation["fingerprint"])
    assert GraphView(GraphDB(graph.path, dsn), None).edge(relation["id"], "examiner")["review"]["decision"] == "confirm"
    vote = engine.feedback()[0]
    seed_rows = [vote, {**vote, "source": "synthetic", "y": 0, "x": dict.fromkeys(vote["x"], 0)}]
    assert fit(seed_rows, Rules())["training_sha256"] != fit([*seed_rows, vote], Rules())["training_sha256"]
    assert engine.update(profiles)["updated"] == 0
    archived = next(profile for profile in profiles if profile.id == relation["source"])
    update = engine.update([replace(archived, archived=True)])
    assert update["updated"] == 1 and update["candidate_pairs"] == 1
    assert view.edge(relation["id"], "examiner") is None
    assert len(engine.feedback()) == 1


def test_ingestion_outbox_permissions_and_evidence_provenance(system):
    client, store, first, _, headers = system
    admin = headers["admin"]
    second = client.post("/api/cases", json={"title": "Parallel investigation"}, headers=admin).json()["id"]
    public = PublicDB(Config(store.settings.root.parent / "public-research"))
    graph = GraphDB.configured(store.settings.root)
    engine = Correlator(graph)
    extraction = ExtractionWorker(store)
    shared = ("An investigator reviewed the encrypted backup transfer associated with relay-pine-runner.net "
              "and pivot-winter-inventory.org. Recorded evidence contained T1486 and country=GB. ")
    for index, case_id in enumerate((first, second)):
        receipt = client.post(f"/api/cases/{case_id}/batches", headers=admin,
                              files={"files": (f"case-{index}.txt", (shared + str(index)).encode())})
        assert receipt.status_code == 202
        assert extraction.process_one()
    correlator = Worker(store, public, engine)
    while correlator.process_one():
        pass
    response = client.get("/api/graph/view", headers=admin)
    assert response.status_code == 200
    relationships = response.json()["edges"]
    assert len(relationships) == 1, response.json()
    identity = relationships[0]["id"]
    info = client.get(f"/api/graph/edge/{identity}", headers=admin).json()
    assert {"domain"} <= {entry["left"]["kind"] for source in info["contributions"] for entry in source["items"]}
    assert all(entry["left"]["citation"]["sha256"] for source in info["contributions"] for entry in source["items"])
    assert client.get("/api/graph/view", headers=headers["outside"]).json()["edges"] == []
    assert client.get(f"/api/graph/edge/{identity}", headers=headers["outside"]).status_code == 404
    vote = {"decision": "reject", "fingerprint": info["fingerprint"]}
    assert client.post(f"/api/graph/edge/{identity}/review", headers=admin, json=vote).status_code == 201
    assert client.get(f"/api/graph/edge/{identity}", headers=admin).json()["review"]["decision"] == "reject"
    assert Correlator(graph).feedback()[0]["y"] == 0
    with store.connect() as db:
        count, _ = verify_ledger(db)
        assert count > 6
        assert db.execute("SELECT COUNT(*) FROM graph_outbox").fetchone()[0] == 0
        assert db.execute("SELECT COUNT(*) FROM audit WHERE action='graph.integrity_verified'").fetchone()[0] >= 2
    report = correlator.update_public()
    assert report["updated"] >= 4
    choices = client.get("/api/graph/cases?source=public&q=LockBit", headers=headers["outside"]).json()["items"]
    assert choices and choices[0]["origin"] == "public"
    assert "justice.gov" in json.dumps(client.get("/api/graph/expand/" + choices[0]["id"], headers=admin).json())
    assert correlator.update_public()["updated"] == 0
    context = client.post("/api/cases", json={"title": "Synthetic public-context exercise"}, headers=admin).json()["id"]
    fixture = Path(__file__).with_name("fixtures") / "graph-demo/public-context.txt"
    response = client.post(f"/api/cases/{context}/batches", headers=admin,
                           files={"files": (fixture.name, fixture.read_bytes())})
    assert response.status_code == 202
    assert extraction.process_one()
    while correlator.process_one():
        pass
    cross_source = client.get("/api/graph/view", params={"focus": context}, headers=admin).json()["edges"]
    assert any(choices[0]["id"] in (edge["source"], edge["target"]) for edge in cross_source)
