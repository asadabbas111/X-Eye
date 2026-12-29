"""Reproducible metrics, model export and training registry utilities."""

from __future__ import annotations

import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, average_precision_score, precision_recall_fscore_support

from .common import digest, file_hash, json_read, json_write


def prf(gold: list[int], prediction: list[int], scores: list[float] | None = None) -> dict[str, Any]:
    """Report metrics and positive support, including empty-class behavior."""
    p, r, f, _ = precision_recall_fscore_support(gold, prediction, average="binary", zero_division=0)
    result = {"precision": float(p), "recall": float(r), "f1": float(f),
              "accuracy": float(accuracy_score(gold, prediction)), "n": len(gold), "positive": sum(gold)}
    if scores is not None and any(gold):
        result["average_precision"] = float(average_precision_score(gold, scores))
    return result


def binary_threshold(gold: list[int], scores: list[float], floor: float = 0.0) -> float:
    """Fit an F1 threshold on validation, favoring precision on ties."""
    candidates = sorted({floor, *(value for value in scores if value >= floor)})
    proposals = [(prf(gold, [int(value >= threshold) for value in scores]), threshold) for threshold in candidates]
    return max(proposals, key=lambda item: (item[0]["f1"], item[0]["precision"], item[1]))[1]


def fit_logistic(
    features: tuple[str, ...], rows: list[dict[str, float]], labels: list[int],
) -> tuple[dict[str, Any], LogisticRegression]:
    """Fit balanced logistic regression and export only inspectable numeric weights."""
    matrix = np.asarray([[row[key] for key in features] for row in rows], dtype=np.float64)
    fit = LogisticRegression(random_state=23, max_iter=600, class_weight="balanced").fit(matrix, labels)
    model = {"features": list(features), "coefficients": dict(zip(features, map(float, fit.coef_[0]))),
             "means": dict(zip(features, map(float, matrix.mean(axis=0)))), "intercept": float(fit.intercept_[0])}
    return model, fit


def register(
    root: Path, name: str, files: list[str], training: dict[str, Any], metrics: dict[str, Any],
    licenses: list[str],
) -> None:
    """Bind model bytes, training provenance, date and metrics to an immutable version."""
    path = root / "registry.json"
    registry = json_read(path) if path.is_file() else {"schema": 1, "models": {}}
    content = {file: file_hash(root / file) for file in files}
    version = digest((name, content, training))[:20]
    registry["models"][name] = {
        "name": name, "version": version, "files": content, "training_data_sha256": digest(training),
        "provenance": training, "metrics": metrics, "licenses": licenses,
        "trained_at": datetime.now(timezone.utc).isoformat(),
    }
    json_write(path, registry)


def export_onnx(model: Any, destination: Path, max_length: int, profile: str, output_name: str) -> Path:
    """Export dynamic shapes and optionally quantize ONNX weights to int8."""
    import torch
    from onnxruntime.quantization import QuantType, quantize_dynamic

    parent = destination.parent
    parent.mkdir(parents=True, exist_ok=True)
    absolute = parent.resolve()
    intermediate = absolute / (destination.stem + ".fp32.onnx")
    dummy = (torch.ones((1, min(32, max_length)), dtype=torch.long),) * 2
    dynamic_output = {0: "batch", 1: "sequence"} if output_name == "logits" else {0: "batch"}
    with torch.inference_mode():
        torch.onnx.export(
            model.cpu().eval(), dummy, str(intermediate), opset_version=17, dynamo=False,
            input_names=["input_ids", "attention_mask"], output_names=[output_name],
            dynamic_axes={"input_ids": {0: "batch", 1: "sequence"},
                          "attention_mask": {0: "batch", 1: "sequence"}, output_name: dynamic_output},
        )
    if profile == "int8":
        quantize_dynamic(str(intermediate), str(destination.resolve()), weight_type=QuantType.QInt8,
                         op_types_to_quantize=["MatMul", "Gather"], extra_options={"MatMulConstBOnly": True})
        intermediate.unlink()
    else:
        intermediate.replace(destination)
    return destination


def copy_tokenizer(source: Path, model_folder: Path) -> None:
    """Copy the Fast tokenizer for runtime use without Transformers."""
    model_folder.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source / "tokenizer.json", model_folder / "tokenizer.json")
