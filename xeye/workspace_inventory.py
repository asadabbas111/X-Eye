"""Read-only inventory of the workspace and offline AI assets."""

from __future__ import annotations

import os
from pathlib import Path

from xeye_ai.engine import load_registry
from xeye_ai.service import model_root
from xeye_research.db import PublicDB

from .store import Store


PROJECT = Path(__file__).resolve().parents[1]
MODEL_PURPOSES = {
    "cyber-ner": "Labels names and cybersecurity terms in text.",
    "attack-mapper": "Suggests related MITRE ATT&CK techniques for review.",
    "evidence-triage": "Ranks evidence for review.",
    "log-anomaly": "Flags unusual log activity for review.",
    "extractive-summary": "Builds summaries from evidence excerpts.",
    "evidence-rag": "Retrieves evidence excerpts for case questions.",
}
INPUTS = (
    ("CyNER annotations", "Labeled text for entity recognition.",
     ("cyner/train.txt", "cyner/valid.txt", "cyner/test.txt")),
    ("MITRE ATT&CK", "Technique catalog for matching.", ("attack/enterprise-attack.json",)),
    ("CISA Known Exploited Vulnerabilities", "Public vulnerability records.", ("kev/known_exploited_vulnerabilities.json",)),
    ("Loghub BGL", "System logs for anomaly fitting and evaluation.", ("bgl/BGL_2k.log",)),
    ("DistilBERT and MiniLM", "Base model files used to prepare the local package.",
     ("distilbert/model.safetensors", "minilm/model.safetensors")),
)


def workspace_inventory(store: Store, public: PublicDB, *, show_paths: bool) -> dict:
    """Report configured locations and release metadata without opening any case records."""
    def entry(label: str, detail: str, path: Path, *, available: bool | None = None) -> dict:
        return {
            "label": label, "detail": detail,
            "path": str(path.resolve()) if show_paths else None,
            "available": path.exists() if available is None else available,
        }

    settings = store.settings
    models_dir = model_root()
    training_dir = Path(os.getenv("XEYE_TRAINING_INPUTS", str(PROJECT / "training-inputs"))).resolve()
    storage = [
        entry("Project folder", "Application source, setup files, and documentation.", PROJECT),
        entry("Case database", "Case records, artifact metadata, findings, and custody history.", store.path),
        entry("Evidence Vault", "Where X-Eye puts new evidence copies.", settings.vault),
        entry("Public Research index", "Captured public sources and the local search index.", public.path),
        entry("Processing scratch", "Temporary files created during evidence processing.", settings.root / "scratch"),
    ]
    legacy_vault = settings.root / "vault"
    if legacy_vault.resolve() != settings.vault.resolve() and legacy_vault.is_dir():
        storage.append(entry("Earlier Vault location", "Earlier evidence copies may be stored here.", legacy_vault))

    try:
        registry = load_registry(models_dir, verify=False)
    except (OSError, ValueError, KeyError, TypeError):
        registry = {}

    return {
        "show_paths": show_paths,
        "storage": storage,
        "model_folder": entry("Installed model files", "ONNX weights, tokenizers, and local model configuration.", models_dir),
        "registry": entry("Model registry", "Records component versions, training provenance, and evaluation metrics.",
                          models_dir / "registry.json"),
        "models": [
            {"name": name, "detail": MODEL_PURPOSES[name], "version": item["version"],
             "trained_at": item.get("trained_at"), "files": sorted(item["files"])}
            for name, item in sorted(registry.items())
        ],
        "training_inputs": entry("Training input folder", "Local staging location for public datasets and base models.",
                                 training_dir),
        "datasets": [
            entry(label, detail, training_dir / files[0].split("/")[0],
                  available=all((training_dir / file).is_file() for file in files))
            for label, detail, files in INPUTS
        ],
        "training_resources": [
            entry("Training source manifest", "Pinned source revisions and file hashes.", PROJECT / "TRAINING_SOURCES.json"),
            entry("Training scripts", "Trainers for entity recognition, semantic search, and statistical models.", PROJECT / "xeye_ai"),
            entry("Training notebooks", "Six walkthroughs that run the component trainers and show held-out metrics.", PROJECT / "notebooks"),
            entry("Training instructions", "Commands for preparing inputs, fitting, assembling, and evaluating a new model bundle.", PROJECT / "PHASE3.md"),
            entry("Model cards", "Model inputs, intended uses, and limits.", PROJECT / "model-cards"),
            entry("Evaluation results", "Measured results for the released models.", PROJECT / "EVALUATION.md"),
        ],
    }
