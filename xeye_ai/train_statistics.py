"""Train and evaluate the Phase 3 triage, anomaly, and extractive salience models."""

from __future__ import annotations

import argparse
import math
from pathlib import Path

import numpy as np
from sklearn.ensemble import IsolationForest

from .common import FEATURES, SUMMARY_FEATURES, digest, file_hash, json_read, json_write, logistic
from .numeric import isolation_score, summary_vector, vector
from .scenarios import SUMMARY_CASES
from .training_common import binary_threshold, fit_logistic, prf, register


def _weak_cases(seed: int, cases: int, rows_per_case: int) -> list[tuple[dict, int]]:
    """Create public synthetic case-level weak labels, with conflicting signals."""
    rng = np.random.default_rng(seed)
    rows = []
    for _ in range(cases):
        base_rate = rng.uniform(.15, .55)
        for _ in range(rows_per_case):
            high = rng.random() < base_rate
            frequency = int(rng.poisson(1.8 if high else 3.0) + 1)
            triage = {
                "indicator": float(rng.random() < (.73 if high else .38)),
                "log_frequency": math.log1p(frequency),
                "rarity": float(rng.beta(3, 2) if high else rng.beta(2, 3)),
                "entity_count": float(min(4, rng.poisson(1.4 if high else .65))),
                "anomaly": float(rng.beta(3, 2.5) if high else rng.beta(1.1, 3.5)),
                "threat_feed": float(rng.random() < (.31 if high else .06)),
                "attack_link": float(rng.beta(3, 2.4) if high else rng.beta(1.4, 3)),
                "has_time": float(rng.random() < .78),
            }
            signal = (
                .8 * triage["indicator"] + .8 * triage["rarity"] + .35 * triage["entity_count"]
                + 1.7 * triage["anomaly"] + 1.55 * triage["threat_feed"] + 1.2 * triage["attack_link"]
                - .32 * triage["log_frequency"] + .18 * triage["has_time"]
            )
            reference = int(signal + rng.normal(0, .6) > 2.1)
            rows.append((triage, reference))
    return rows


def _feedback(path: Path | None):
    rows = []
    if path:
        for row in json_read(path):
            features = row["features"]
            if set(features) != set(FEATURES) or not all(math.isfinite(float(x)) for x in features.values()):
                raise ValueError("Invalid triage feedback feature vector.")
            if row["relevant"] not in (0, 1):
                raise ValueError("Invalid feedback label.")
            rows.append((features, int(row["relevant"])))
    return rows


def train_triage(root: Path, output: Path, feedback_path: Path | None = None) -> None:
    """Bootstrap artifact priority and optionally apply local investigator labels."""
    simulated = _weak_cases(101, 36, 18)
    training = simulated + _feedback(feedback_path)
    validation = _weak_cases(102, 8, 18)
    test = _weak_cases(103, 15, 18)
    model, _ = fit_logistic(FEATURES, [row for row, _ in training], [label for _, label in training])
    scores = [logistic(model, row) for row, _ in validation]
    model["threshold"] = binary_threshold([label for _, label in validation], scores)
    snapshot = root / "kev/known_exploited_vulnerabilities.json"
    catalog = json_read(snapshot)
    model["kev_ids"] = sorted({row["cveID"] for row in catalog["vulnerabilities"]})
    model["kev_date"] = catalog["dateReleased"]
    json_write(output / "triage/model.json", model)

    def evaluate(rows):
        estimates = [logistic(model, row) for row, _ in rows]
        return prf([label for _, label in rows], [int(score >= model["threshold"]) for score in estimates], estimates)

    metrics = {"train": len(training), "feedback_rows": len(training) - len(simulated),
               "validation": evaluate(validation), "test": evaluate(test),
               "mean_abs_shap": {key: float(np.mean([abs(model["coefficients"][key] *
                                                         (row[key] - model["means"][key])) for row, _ in test]))
                                 for key in FEATURES}}
    provenance = {"train_sha": digest(simulated), "validation_sha": digest(validation), "test_sha": digest(test),
                  "logistic_seed": 23, "kev_snapshot": file_hash(snapshot)}
    if feedback_path:
        provenance["local_feedback_sha"] = file_hash(feedback_path)
    register(output, "evidence-triage", ["triage/model.json"], provenance, metrics, ["CISA KEV CC0", "CC0 X-Eye scenarios"])
    print("Triage test:", metrics["test"], flush=True)


def _bgl(path: Path) -> list[tuple[list[float], int]]:
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        columns = line.split(maxsplit=9)
        if len(columns) != 10:
            continue
        # Hide the label and source severity columns from the forest.
        message = columns[-1]
        rows.append((vector(message), int(columns[0] != "-")))
    return rows


def train_anomaly(root: Path, output: Path) -> None:
    """Train on chronological normal BGL logs and evaluate on later alerts."""
    dataset = root / "bgl/BGL_2k.log"
    samples = _bgl(dataset)
    cut1, cut2 = int(len(samples) * .6), int(len(samples) * .8)
    matrix = np.asarray([row for row, label in samples[:cut1] if label == 0], dtype=np.float32)
    forest = IsolationForest(n_estimators=32, random_state=23, max_samples=min(128, len(matrix)),
                             n_jobs=1, contamination="auto").fit(matrix)
    model = {"trees": [], "max_samples": forest.max_samples_}
    for fitted in forest.estimators_:
        tree = fitted.tree_
        model["trees"].append({"left": tree.children_left.tolist(), "right": tree.children_right.tolist(),
                               "thresholds": tree.threshold.tolist(), "features": tree.feature.tolist(),
                               "counts": tree.n_node_samples.tolist()})
    valid = samples[cut1:cut2]
    scores = [isolation_score(model, row) for row, _ in valid]
    model["threshold"] = binary_threshold([label for _, label in valid], scores)
    json_write(output / "anomaly/model.json", model)

    def evaluate(rows):
        scores = [isolation_score(model, row) for row, _ in rows]
        return prf([label for _, label in rows], [int(score >= model["threshold"]) for score in scores], scores)

    report = {"train_normals": len(matrix), "train_block": cut1, "validation": evaluate(valid),
              "test": evaluate(samples[cut2:]), "threshold": model["threshold"]}
    register(output, "log-anomaly", ["anomaly/model.json"],
             {"BGL_2k_sha": file_hash(dataset), "cut_points": [cut1, cut2],
              "selection": "chronological, positives excluded during fit"}, report,
             ["Loghub research and academic use"])
    print("Anomaly test:", report["test"], flush=True)


def train_summary(output: Path) -> None:
    """Train a selection model and assess exact source faithfulness."""
    def examples(part):
        return [(text, summary_vector(text, score, True, "UTC" in text), label)
                for case in SUMMARY_CASES[part] for text, score, label in case]

    training, validation, test = [examples(part) for part in ("train", "validation", "test")]
    model, _ = fit_logistic(SUMMARY_FEATURES, [row[1] for row in training], [row[2] for row in training])
    model["threshold"] = binary_threshold([row[2] for row in validation],
                                          [logistic(model, row[1]) for row in validation])
    json_write(output / "summary/model.json", model)

    def evaluate(rows):
        scores = [logistic(model, row[1]) for row in rows]
        selected = [row[0] for row, score in zip(rows, scores) if score >= model["threshold"]]
        sources = {row[0] for row in rows}
        return {**prf([row[2] for row in rows], [int(score >= model["threshold"]) for score in scores]),
                "citation_coverage": sum(sentence in sources for sentence in selected) / len(selected) if selected else None,
                "exact_source_support": sum(sentence in sources for sentence in selected),
                "sentences_selected": len(selected)}

    report = {"train": len(training), "validation": evaluate(validation), "test": evaluate(test)}
    register(output, "extractive-summary", ["summary/model.json"],
             {"scenarios": digest(SUMMARY_CASES), "train_sha": digest(SUMMARY_CASES["train"])}, report,
             ["CC0 X-Eye scenarios"])
    print("Summary test:", report["test"], flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--component", choices=("all", "triage", "anomaly", "summary"), default="all")
    parser.add_argument("--feedback", type=Path)
    args = parser.parse_args()
    if args.component in ("all", "triage"):
        train_triage(args.inputs, args.output, args.feedback)
    if args.component in ("all", "anomaly"):
        train_anomaly(args.inputs, args.output)
    if args.component in ("all", "summary"):
        train_summary(args.output)
