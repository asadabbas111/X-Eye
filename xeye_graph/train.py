"""Train and evaluate a portable logistic case-link model using offline labels."""

from __future__ import annotations

import argparse
import json
from collections import Counter
from itertools import combinations
from pathlib import Path

import numpy as np

from xeye.config import Settings
from xeye.store import canonical, utcnow
from xeye_research.domain import PublicDoc, hash_bytes

from .db import GraphDB
from .domain import digest
from .project import Projector
from .service import Correlator, baseline_score, model_version, predict
from .signals import NAMES, Rules, features
from .synthetic import training_pairs

LABELS = Path(__file__).with_name("public-labels.json")


def public_rows(projector: Projector) -> dict:
    """Use curated, source-attributed public summaries and held-out campaign groups."""
    manifest = json.loads(LABELS.read_bytes())
    dataset = {}
    for split, records in manifest["splits"].items():
        pairs = {}
        for campaign, rows in records.items():
            for i, (title, text, url, published) in enumerate(rows):
                content = hash_bytes((title + "\n" + text).encode())
                document = PublicDoc(digest([campaign, i, url])[:32], "manual_labels", "review", "incident",
                                     "official", "Source cited; X-Eye-authored projection", url, url, title, text,
                                     published, manifest["reviewed_at"], content, content, "X-Eye authors", "projection", True)
                profile = projector.public(document)
                pairs[profile.id] = (campaign, profile)
        profiles = [val[1] for val in pairs.values()]
        projector.encode_many(profiles)
        dataset[split] = [(f"public:{split}:{left[0]}:{right[0]}", int(left[0] == right[0]), left[1], right[1])
                          for left, right in combinations(pairs.values(), 2)]
    return dataset


def _rows(pairs, rules: Rules, rarity: dict, source: str) -> list[dict]:
    result = []
    for group, label, left, right in pairs:
        vector, support = features(left, right, rules, rarity)
        # The first stage abstains without adequate cited support. Retain its misses in evaluation.
        result.append({"group": group, "source": source, "y": label, "x": vector, "supported": bool(support)})
    return result


def fit(rows: list[dict], rules: Rules) -> dict:
    """Fit L2-regularized logistic regression by deterministic Newton iterations."""
    usable = [row for row in rows if row.get("supported", True)]
    matrix = np.asarray([[1., *(row["x"][name] for name in NAMES)] for row in usable])
    labels = np.asarray([row["y"] for row in usable], dtype=np.float64)
    if len(set(labels)) != 2:
        raise ValueError("Training requires both supported positive and negative examples.")
    # Investigator votes carry modestly more weight than planted examples.
    weight = np.asarray([2. if row["source"] == "investigator" else 1. for row in usable])
    penalty = np.diag([.1] + [2.] * len(NAMES))
    coefficients = np.zeros(len(NAMES) + 1)
    for _ in range(30):
        probabilities = 1 / (1 + np.exp(np.clip(-(matrix @ coefficients), -40, 40)))
        derivative = matrix.T @ (weight * (probabilities - labels)) + penalty @ coefficients
        hessian = matrix.T @ (matrix * (weight * probabilities * (1 - probabilities))[:, None]) + penalty
        step = np.linalg.solve(hessian, derivative)
        coefficients -= step
        if np.linalg.norm(step) <= 1e-7:
            break
    body = {"model": "logistic-case-link", "intercept": float(coefficients[0]),
            "weights": {name: float(coef) for name, coef in zip(NAMES, coefficients[1:], strict=True)},
            "training_sha256": digest(rows), "trained_at": utcnow(), "signal_version": rules.data["version"]}
    return {**body, "version": model_version(body)}


def metrics(rows: list[dict], values: list[float], cutoff: float) -> dict:
    """Measure retrieval-gated prediction quality and rank AUC with ties."""
    counts = Counter((row["y"], score >= cutoff) for row, score in zip(rows, values, strict=True))
    tp, fn, fp, tn = (counts[1, True], counts[1, False], counts[0, True], counts[0, False])
    rank = {0: [], 1: []}
    for row, score in zip(rows, values, strict=True):
        rank[row["y"]].append(score)
    comparison = sum(1. if p > n else .5 if p == n else 0. for p in rank[1] for n in rank[0])
    return {"pairs": len(rows), "true_positive": tp, "false_positive": fp, "true_negative": tn, "false_negative": fn,
            "precision": tp / (tp + fp) if tp + fp else None, "recall": tp / (tp + fn) if tp + fn else None,
            "false_link_rate": fp / (fp + tn) if fp + tn else None,
            "roc_auc": comparison / (len(rank[0]) * len(rank[1])) if rank[0] and rank[1] else None}


def run(output: Path, report: Path, *, feedback: list[dict] | None = None, rules: Rules | None = None) -> dict:
    """Fit on independent synthetic/public groups and evaluate at the declared cutoff."""
    options = rules or Rules()
    settings = Settings.from_env()
    from xeye.store import Store
    projector = Projector(Store(settings))
    reference = Correlator(GraphDB(settings.root / "phase5-graph.sqlite3"), options, model=None)
    public = public_rows(projector)
    sets = {name: _rows(training_pairs(seed, count), options, reference.rarity, "synthetic")
            + _rows(public[name], options, reference.rarity, "public")
            for name, seed, count in (("train", 2491, 240), ("validation", 2187, 64), ("test", 3519, 96))}
    sets["train"] += feedback or []
    model = fit(sets["train"], options)
    cutoff = options.data["threshold"]
    reports = {}
    for name in ("validation", "test"):
        for source in ("combined", "synthetic", "public"):
            rows = [row for row in sets[name] if source == "combined" or row["source"] == source]
            reports[name + "/" + source] = {
                "learned": metrics(rows, [predict(row["x"], model) if row["supported"] else 0. for row in rows], cutoff),
                "baseline": metrics(rows, [baseline_score(row["x"], options) if row["supported"] else 0. for row in rows], cutoff)}
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = output.with_suffix(".new")
    temporary.write_text(canonical(model) + "\n", encoding="utf-8")
    temporary.replace(output)
    report.parent.mkdir(parents=True, exist_ok=True)
    report.write_text(json.dumps({"model_version": model["version"], "threshold": cutoff, "results": reports,
                                  "training_sources": dict(Counter(row["source"] for row in sets["train"]))},
                                 indent=2) + "\n", encoding="utf-8")
    return model


def main() -> None:
    """Train locally, with optional opt-in training on consensus investigator votes."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--feedback", action="store_true", help="Opt in to training on this workspace's reviews")
    args = parser.parse_args()
    feedback = None
    if args.feedback:
        graph = GraphDB.configured(Settings.from_env().root)
        graph.initialize()
        feedback = Correlator(graph, model=None, public_rarity=False).feedback()
    model = run(args.out, args.report, feedback=feedback)
    print(canonical({"model_version": model["version"], "investigator_examples": len(feedback or [])}))


if __name__ == "__main__":
    main()
