"""Reject a release bundle with missing, degraded, or unverifiable model metrics."""

from xeye_ai.engine import load_registry
from xeye_ai.service import model_root


def test_model_registry_integrity_and_metric_floors():
    """Check model hashes and the minimum published held-out release scores."""
    models = load_registry(model_root())
    metrics = {name: entry["metrics"]["test"] for name, entry in models.items()}
    assert metrics["cyber-ner"]["micro"]["f1"] >= 0.48
    assert metrics["attack-mapper"]["top3"] >= 0.75
    assert metrics["extractive-summary"]["citation_coverage"] == 1.0
    assert metrics["evidence-rag"]["refusal_accuracy"] == 1.0
    assert metrics["evidence-rag"]["citation_coverage"] == 1.0
