"""Incremental posting-list joins, scoring, explainable edges and feedback."""

from __future__ import annotations

import json
import math
from collections import defaultdict
from pathlib import Path
from typing import Callable, Iterable

import ppdeep

from xeye.store import canonical, uid, utcnow

from .db import GraphDB, Session
from .domain import Profile, digest, link_id
from .project import references
from .signals import NAMES, Rules

DEFAULT_MODEL = Path(__file__).with_name("link-model.json")
MODEL_ENGINE = "logistic-case-link"
MAX_GENERIC_BUCKET = 96


def _sigmoid(value: float) -> float:
    return 1 / (1 + math.exp(-max(-40, min(value, 40))))


def baseline_score(values: dict, rules: Rules) -> float:
    """Return the transparent weighted-sum baseline in points out of 100."""
    return min(100., 100 * sum(values[name] * rules.data["weights"][name] for name in NAMES))


def predict(values: dict, model: dict) -> float:
    """Estimate link probability as a percent using exported logistic weights."""
    return 100 * _sigmoid(model["intercept"] + sum(model["weights"][name] * values[name] for name in NAMES))


def model_version(body: dict) -> str:
    """Calculate the exported model identity independently of its version field."""
    return digest({key: value for key, value in body.items() if key != "version"})[:16]


def score(features: dict, support: dict, rules: Rules, model: dict | None) -> dict:
    """Give exact per-feature contributions and provenance for every scored signal."""
    baseline = baseline_score(features, rules)
    probability = predict(features, model) if model else None
    total = probability if model else baseline
    ordered = sorted(support, key=lambda name: abs(features[name] * (model["weights"][name] if model else rules.data["weights"][name])), reverse=True)
    summary = {"exact": "normalized indicator overlap", "domain": "similar domains",
               "username": "similar usernames", "file": "near-duplicate file signatures",
               "semantic": "similar evidence narratives", "topic": "the same malware or campaign name in the reports",
               "ttp": "shared ATT&CK techniques",
               "time": "nearby observed dates", "geo": "nearby reported places"}
    reasons = []
    for name in ordered:
        reason = {"signal": name, "value": round(features[name], 6), "items": support[name],
                  "baseline_points": round(100 * features[name] * rules.data["weights"][name], 5)}
        if model:
            reason["log_odds"] = round(features[name] * model["weights"][name], 6)
        reasons.append(reason)
    return {"classification": "INFERENCE", "score": round(total, 5), "baseline": round(baseline, 5),
            "probability": round(probability, 5) if probability is not None else None,
            "model": MODEL_ENGINE if model else "weighted-baseline",
            "model_version": model["version"] if model else rules.identity[:16],
            "signal_version": rules.data["version"], "baseline_version": rules.identity[:16],
            "intercept": model["intercept"] if model else None,
            "reason": ("Possible link based on " + ", ".join(summary[name] for name in ordered) + "."),
            "contributions": reasons, "features": features}


def _items(profile: Profile) -> tuple[list[tuple], list[tuple]]:
    """Build evidence and typed observation adjacency owned by one case."""
    nodes = [(profile.id, profile.id, "Case", profile.origin, profile.label, None)]
    links: set[tuple] = set()
    for item in profile.items:
        pointer = item.citation
        if not pointer.get("evidence_id") or not pointer.get("sha256"):
            continue
        evidence = "e:" + digest((profile.id, pointer["evidence_id"]))[:26]
        if item.kind == "evidence":
            nodes.append((profile.id, evidence, "Evidence", profile.origin, item.value, canonical(pointer)))
            links.add((profile.id, profile.id, evidence, "has_evidence", 1.))
        elif item.kind not in {"time", "narrative"}:
            kind = "Entity" if item.kind.startswith("entity:") or item.kind in {"geo", "point", "ttp", "topic"} else "Indicator"
            node = "i:" + digest((profile.id, item.kind, item.value))[:26]
            nodes.append((profile.id, node, kind, item.kind, item.value,
                          canonical({**pointer, "classification": item.classification})))
            links.add((profile.id, evidence, node, "observed_in" if item.classification == "FACT" else "inferred_from", 1.))
    known = {node[1] for node in nodes}
    return nodes, sorted(edge for edge in links if edge[1] in known and edge[2] in known)


class Correlator:
    """Materialize only pairs touched by changed posting lists or existing edges."""

    def __init__(self, db: GraphDB, rules: Rules | None = None, model: Path | None = DEFAULT_MODEL,
                 public_rarity: bool = True) -> None:
        self.db = db
        self.rules = rules or Rules()
        self.model = json.loads(model.read_bytes()) if model else None
        if self.model and (self.model["version"] != model_version(self.model)
                           or self.model["signal_version"] != self.rules.data["version"]
                           or set(self.model["weights"]) != set(NAMES)):
            raise ValueError("Model version or feature schema mismatch.")
        if public_rarity:
            count, frequencies = references()
            self.rarity = {key: (1 + math.log((1 + count) / (1 + freq))) / (1 + math.log(1 + count))
                           for key, freq in frequencies.items()}
        else:
            self.rarity = {}
        self.scoring_key = digest((self.rules.identity, self.model["version"] if self.model else "baseline", sorted(self.rarity.items())))

    def fuzzy(self, sha256: str, data: bytes | None) -> str | None:
        """Reuse format-verified ssdeep signatures only after the caller re-verifies bytes."""
        with self.db.connect() as db:
            row = db.execute("SELECT signature FROM graph_fuzzy_cache WHERE sha256=?", (sha256,)).fetchone()
            if row:
                return row["signature"]
        if data is None:
            return None
        signature = ppdeep.hash(data)
        with self.db.connect(write=True) as db:
            db.execute("INSERT INTO graph_fuzzy_cache VALUES(?,?) ON CONFLICT(sha256) DO NOTHING", (sha256, signature))
        return signature

    def _save(self, db: Session, profile: Profile, fingerprint: str, tokens: set[str]) -> None:
        db.execute("""INSERT INTO graph_profiles VALUES(?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET
                      label=excluded.label,origin=excluded.origin,occurred=excluded.occurred,archived=excluded.archived,
                      payload=excluded.payload,digest=excluded.digest""",
                   (profile.id, profile.label, profile.origin, profile.occurred, int(profile.archived),
                    canonical(profile.payload()), fingerprint))
        db.execute("DELETE FROM graph_postings WHERE case_id=?", (profile.id,))
        db.execute("DELETE FROM graph_nodes WHERE case_id=?", (profile.id,))
        nodes, adjacency = _items(profile)
        db.many("INSERT INTO graph_nodes VALUES(?,?,?,?,?,?)", nodes)
        db.many("INSERT INTO graph_adjacency VALUES(?,?,?,?,?)", adjacency)
        db.many("INSERT INTO graph_postings VALUES(?,?)", [(key, profile.id) for key in sorted(tokens)])

    def _neighbors(self, db: Session, identity: str, tokens: set[str]) -> set[str]:
        sql = f"""WITH matched AS (
                   SELECT p.token,p.case_id,COUNT(*) OVER(PARTITION BY p.token) AS frequency
                   FROM graph_postings p WHERE p.token IN ({db.set_query()}))
                  SELECT DISTINCT case_id FROM matched WHERE frequency<=? OR
                    token LIKE 'ip:%' OR token LIKE 'domain:%' OR token LIKE 'hash:%' OR
                    token LIKE 'wallet:%' OR token LIKE 'email:%' OR token LIKE 'username:%'"""
        # psycopg uses percent markers, including escaped literal LIKE patterns.
        if db.postgres:
            sql = sql.replace("%", "%%")
        neighbors = {row["case_id"] for row in db.execute(sql, (canonical(sorted(tokens)), MAX_GENERIC_BUCKET))}
        neighbors.update(row["peer"] for row in db.execute(
            "SELECT b AS peer FROM graph_links WHERE a=? UNION SELECT a AS peer FROM graph_links WHERE b=?",
            (identity, identity)))
        return neighbors - {identity}

    def _rescore(self, db: Session, left: Profile, right: Profile) -> bool:
        from .signals import features

        identity = link_id(left.id, right.id)
        if left.archived or right.archived:
            db.execute("DELETE FROM graph_links WHERE id=?", (identity,))
            return False
        values, support = features(left, right, self.rules, self.rarity)
        # A report attached to a private case can otherwise echo itself as a second case.
        if support and (left.origin == "public" or right.origin == "public"):
            external = [item for entries in support.values() for item in entries]
            if external and all(item["left"]["citation"].get("source_url")
                                and item["left"]["citation"]["source_url"] == item["right"]["citation"].get("source_url")
                                for item in external):
                support = {}
        report = score(values, support, self.rules, self.model) if support else None
        if not report or report["score"] < self.rules.data["threshold"]:
            db.execute("DELETE FROM graph_links WHERE id=?", (identity,))
            return False
        db.execute("""INSERT INTO graph_links VALUES(?,?,?,?,?,?,?) ON CONFLICT(a,b) DO UPDATE SET
                      score=excluded.score,baseline=excluded.baseline,explanation=excluded.explanation,
                      updated_at=excluded.updated_at""",
                   (left.id, right.id, identity, report["score"], report["baseline"], canonical(report), utcnow()))
        db.execute("DELETE FROM graph_link_types WHERE id=?", (identity,))
        terms = {item["left"]["kind"] for grouping in support.values() for item in grouping}
        db.many("INSERT INTO graph_link_types VALUES(?,?)", [(identity, term) for term in sorted(terms)])
        return True

    def update(self, profiles: Iterable[Profile], *, public_snapshot: str | None = None,
               verify_peer: Callable[[Profile], Profile] | None = None) -> dict:
        """Commit changed profiles and induced pair rescoring in a single graph transaction."""
        proposed = {profile.id: profile for profile in profiles}
        metrics = {"updated": 0, "candidate_pairs": 0, "links": 0}
        checked: dict[str, Profile] = {}
        with self.db.connect(write=True) as db:
            if public_snapshot is not None:
                for row in db.execute("SELECT payload FROM graph_profiles WHERE origin='public' AND archived=0"):
                    profile = Profile.read(json.loads(row["payload"]))
                    if profile.id not in proposed:
                        proposed[profile.id] = Profile(profile.id, profile.label, "public", profile.occurred, archived=True)
            tokens = {}
            for identity, profile in proposed.items():
                fingerprint = digest((self.scoring_key, profile.payload()))
                old = db.execute("SELECT digest FROM graph_profiles WHERE id=?", (identity,)).fetchone()
                if old and old["digest"] == fingerprint:
                    continue
                tokens[identity] = self.rules.tokens(profile)
                self._save(db, profile, fingerprint, tokens[identity])
            metrics["updated"] = len(tokens)
            # Stream candidates by changed case and score each changed pair once.
            for identity, keys in sorted(tokens.items()):
                neighbors = self._neighbors(db, identity, keys)
                targets = [peer for peer in sorted(neighbors) if peer not in tokens or peer > identity]
                metrics["candidate_pairs"] += len(targets)
                cached = {row["id"]: Profile.read(json.loads(row["payload"])) for row in db.execute(
                    f"SELECT id,payload FROM graph_profiles WHERE id IN ({db.set_query()})", (canonical(targets),))
                    if row["id"] not in proposed}
                for peer in targets:
                    first, second = sorted((identity, peer))
                    if peer in proposed:
                        adjacent = proposed[peer]
                    else:
                        if peer not in checked:
                            checked[peer] = verify_peer(cached[peer]) if verify_peer else cached[peer]
                        adjacent = checked[peer]
                    profiles_by_id = {identity: proposed[identity], peer: adjacent}
                    metrics["links"] += self._rescore(db, profiles_by_id[first], profiles_by_id[second])
            if public_snapshot is not None:
                db.execute("INSERT INTO graph_meta VALUES('public_snapshot',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                           (public_snapshot,))
            db.execute("INSERT INTO graph_meta VALUES('scoring',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (self.scoring_key,))
        return metrics

    def review(self, pair: str, actor: str, decision: str, expected: str) -> dict | None:
        """Append a vote with its exact feature vector and edge fingerprint."""
        with self.db.connect(write=True) as db:
            row = db.execute("SELECT * FROM graph_links WHERE id=?", (pair,)).fetchone()
            if not row or digest(row["explanation"]) != expected:
                return None
            identify = uid()
            report = json.loads(row["explanation"])
            db.execute("INSERT INTO graph_reviews VALUES(?,?,?,?,?,?,?,?,?)",
                       (identify, row["a"], row["b"], actor, decision, report["model_version"],
                        canonical(report["features"]), expected, utcnow()))
            return {"id": identify, "decision": decision, "reference": report["model_version"]}

    def feedback(self) -> list[dict]:
        """Return consensus labels grouped by pair and exact reviewed explanation version."""
        with self.db.connect() as db:
            voting = db.execute("""WITH recent AS (SELECT *,ROW_NUMBER() OVER(PARTITION BY a,b,actor
                 ORDER BY created_at DESC,id DESC) AS rn FROM graph_reviews)
                 SELECT * FROM recent WHERE rn=1 ORDER BY created_at,id""").fetchall()
        groups = defaultdict(list)
        for row in voting:
            groups[(row["a"], row["b"], row["digest"])].append(row)
        latest: dict[tuple, dict] = {}
        for (a, b, ref), rows in groups.items():
            confirmations = sum(row["decision"] == "confirm" for row in rows)
            if 2 * confirmations != len(rows):
                latest[a, b] = {"group": "feedback:" + link_id(a, b), "y": int(2 * confirmations > len(rows)),
                                "x": json.loads(rows[-1]["features"]), "version": ref, "source": "investigator"}
        return list(latest.values())
