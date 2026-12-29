"""Train a local ATT&CK alignment adapter and a conservative RAG acceptance model."""

from __future__ import annotations

import argparse
import re
import shutil
from pathlib import Path
from typing import Any

import numpy as np
import torch
from sentence_transformers import SentenceTransformer

from .common import QA_FEATURES, digest, file_hash, json_read, json_write, logistic
from .onnx_cpu import CpuModel, unit
from .retrieval import qa_features, rank_query
from .scenarios import ATTACK_NEGATIVE, ATTACK_ROWS, QA_CASES
from .training_common import copy_tokenizer, export_onnx, fit_logistic, prf, register


class EmbedExport(torch.nn.Module):
    """Export the SentenceTransformer model's mean-pooling contract."""

    def __init__(self, encoder):
        super().__init__()
        self.encoder = encoder

    def forward(self, input_ids, attention_mask):
        tokens = self.encoder(input_ids=input_ids, attention_mask=attention_mask, return_dict=False)[0]
        mask = attention_mask.unsqueeze(-1).to(tokens.dtype)
        pooled = torch.sum(tokens * mask, dim=1) / torch.clamp(mask.sum(dim=1), min=1e-9)
        return torch.nn.functional.normalize(pooled, dim=1)


def encoder(root: Path, output: Path, profile: str, threads: int) -> CpuModel:
    """Export the public MiniLM base and use the exact delivered CPU embeddings."""
    folder = output / "encoder"
    onnx = folder / "model.onnx"
    if not onnx.exists():
        source = root / "minilm"
        copy_tokenizer(source, folder)
        staged_quantized = source / "onnx/model_quint8_avx2.onnx"
        if profile == "int8" and staged_quantized.is_file():
            shutil.copyfile(staged_quantized, onnx)
        else:
            model = SentenceTransformer(str(source.resolve()), device="cpu", local_files_only=True)
            export_onnx(EmbedExport(model[0].auto_model), onnx, 160, profile, "embedding")
    return CpuModel(onnx, folder / "tokenizer.json", 160, threads)


def _strip(text: str) -> str:
    text = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", text)
    text = re.sub(r"\(Citation:[^)]+\)", "", text)
    return re.sub(r"\s+", " ", text).strip()


def technique_catalog(root: Path) -> list[dict[str, str]]:
    """Read active Enterprise technique descriptions from the pinned STIX export."""
    catalog = []
    for obj in json_read(root / "attack/enterprise-attack.json")["objects"]:
        if obj.get("type") != "attack-pattern" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        ref = next((entry for entry in obj.get("external_references", ())
                    if entry.get("source_name") == "mitre-attack" and entry.get("external_id")), None)
        if ref:
            catalog.append({"id": ref["external_id"], "name": obj["name"], "url": ref["url"],
                            "description": _strip(obj.get("description", ""))[:680]})
    return sorted(catalog, key=lambda item: item["id"])


def attack_vectors(model: CpuModel, catalog: list[dict[str, str]]) -> np.ndarray:
    """Embed technique descriptions with the local SentenceTransformer graph."""
    return model.encode([item["name"] + ". " + item["description"] for item in catalog])


def attack_scores(x: np.ndarray, store: np.ndarray, adapter: np.ndarray) -> np.ndarray:
    return unit(x @ adapter) @ store.T


def train_attack(root: Path, output: Path, model: CpuModel, profile: str) -> None:
    """Fit a residual semantic projection and calibrate the review threshold."""
    catalog = technique_catalog(root)
    names = {item["id"]: index for index, item in enumerate(catalog)}
    truth = [names[key] for key in ATTACK_ROWS]
    store = attack_vectors(model, catalog)
    train = model.encode([text[0] for text in ATTACK_ROWS.values()])
    identity = np.eye(store.shape[1], dtype=np.float32)
    residual = train.T @ np.linalg.solve(train @ train.T + np.eye(len(train), dtype=np.float32) * 1.5,
                                         store[truth] - train)
    adapter = identity + residual
    report: dict[str, Any] = {"catalog_size": len(catalog), "training_pairs": len(truth), "profile": profile}
    threshold = 0.0
    for index, split in ((1, "validation"), (2, "test")):
        positives = [rows[index] for rows in ATTACK_ROWS.values()]
        negatives = [text for part, text in ATTACK_NEGATIVE if part == split]
        data = attack_scores(model.encode(positives + negatives), store, adapter)
        order = np.argsort(-data, axis=1, kind="stable")
        raw = data[np.arange(len(data)), order[:, 0]]
        correctness = [int(order[row, 0] == truth[row]) if row < len(truth) else 0 for row in range(len(data))]
        if split == "validation":
            threshold = max(0.38, float(np.max(raw[len(truth):]) + .015))
        report[split] = {"positive": len(positives), "out_of_scope": len(negatives), "threshold": threshold,
                         "top1": sum(correctness) / len(truth),
                         "top3": sum(target in order[i, :3] for i, target in enumerate(truth)) / len(truth),
                         "top5": sum(target in order[i, :5] for i, target in enumerate(truth)) / len(truth),
                         "correct_emitted": sum(int(correctness[i] and raw[i] >= threshold) for i in range(len(data))),
                         "emitted": sum(int(value >= threshold) for value in raw),
                         "out_of_scope_refused": sum(int(value < threshold) for value in raw[len(truth):])}
    destination = output / "attack"
    destination.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(destination / "matrix.npz", catalog=store, adapter=adapter)
    json_write(destination / "catalog.json", [{k: v for k, v in item.items() if k != "description"} for item in catalog])
    json_write(destination / "config.json", {"threshold": threshold})
    register(output, "attack-mapper",
             ["encoder/model.onnx", "encoder/tokenizer.json", "attack/matrix.npz", "attack/catalog.json", "attack/config.json"],
             {"attack_snapshot": file_hash(root / "attack/enterprise-attack.json"),
              "annotated_mapping_sha": digest(ATTACK_ROWS), "out_of_scope_sha": digest(ATTACK_NEGATIVE),
              "train_pairs_sha": digest([(key, row[0]) for key, row in ATTACK_ROWS.items()]),
              "base": file_hash(output / "encoder/model.onnx")},
             report, ["Apache-2.0 MiniLM", "MITRE ATT&CK terms", "CC0 X-Eye scenarios"])
    print("ATT&CK test:", report["test"], flush=True)


def train_qa(root: Path, output: Path, encoder_model: CpuModel, profile: str) -> None:
    """Train refusal scoring and choose operating thresholds using validation only."""
    features, targets = [], []
    for first, second, question, negative in QA_CASES["train"]:
        texts = [first, second]
        matrix = encoder_model.encode(texts)
        prompts = encoder_model.encode([question, negative])
        for i, prompt in enumerate((question, negative)):
            for row, (text, score) in enumerate(zip(texts, matrix @ prompts[i])):
                features.append(qa_features(prompt, text, float(score)))
                targets.append(int(i == 0 and row == 0))
    model, _ = fit_logistic(QA_FEATURES, features, targets)
    model.update({"min_similarity": .34, "min_coverage": .29, "min_margin": .045})

    def evaluate(split: str, configuration: dict) -> dict:
        labels, predictions, resolved = [], [], []
        for first, second, question, negative in QA_CASES[split]:
            texts = [first, second]
            matrix = encoder_model.encode(texts)
            for index, prompt in enumerate((question, negative)):
                selected, _ = rank_query(prompt, texts, encoder_model, configuration, matrix=matrix)
                labels.append(int(index == 0))
                predictions.append(int(selected is not None))
                resolved.append(int(selected == 0 and index == 0))
        positive = sum(labels)
        refusal_accuracy = sum(a == 0 and b == 0 for a, b in zip(labels, predictions)) / (len(labels) - positive)
        return {**prf(labels, predictions), "refusal_accuracy": refusal_accuracy, "correct_answers": sum(resolved),
                "answer_exact_source_accuracy": sum(resolved) / positive, "answered": sum(predictions),
                "citation_coverage": 1.0 if any(predictions) else None}

    trials = []
    for value in (.38, .48, .56, .64, .72, .8):
        model["threshold"] = value
        trials.append((value, evaluate("validation", model)))
    chosen, validation = max(trials, key=lambda case: (case[1]["refusal_accuracy"], case[1]["correct_answers"], -case[0]))
    model["threshold"] = chosen
    json_write(output / "rag/model.json", model)
    report = {"train_pairs": len(targets), "validation": validation, "test": evaluate("test", model), "profile": profile}
    register(output, "evidence-rag", ["encoder/model.onnx", "encoder/tokenizer.json", "rag/model.json"],
             {"labels": digest(QA_CASES), "train_sha": digest(QA_CASES["train"]),
              "base": file_hash(output / "encoder/model.onnx")},
             report, ["Apache-2.0 MiniLM", "CC0 X-Eye scenarios"])
    print("RAG test:", report["test"], flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--component", choices=("both", "attack", "rag"), default="both")
    parser.add_argument("--profile", choices=("int8", "fp32"), default="int8")
    parser.add_argument("--threads", type=int, default=3)
    args = parser.parse_args()
    torch.set_num_threads(args.threads)
    shared = encoder(args.inputs, args.output, args.profile, args.threads)
    if args.component in ("both", "attack"):
        train_attack(args.inputs, args.output, shared, args.profile)
    if args.component in ("both", "rag"):
        train_qa(args.inputs, args.output, shared, args.profile)
