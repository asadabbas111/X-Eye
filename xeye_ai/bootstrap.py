"""Explicit connected setup for pinned open training inputs. Never imported by runtime."""

from __future__ import annotations

import argparse
import shutil
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.request import Request, urlopen

from .common import file_hash, json_write

SOURCES = {
    "distilbert": ("hf", "distilbert/distilbert-base-uncased", "12040accade4e8a0f71eabdb258fecc2e7e948be", (
        "config.json", "model.safetensors", "tokenizer.json", "tokenizer_config.json", "vocab.txt", "LICENSE",
    )),
    "minilm": ("hf", "sentence-transformers/all-MiniLM-L6-v2", "1110a243fdf4706b3f48f1d95db1a4f5529b4d41", (
        "config.json", "model.safetensors", "tokenizer.json", "tokenizer_config.json", "vocab.txt",
        "modules.json", "1_Pooling/config.json", "config_sentence_transformers.json", "sentence_bert_config.json",
        "special_tokens_map.json",
        "onnx/model_quint8_avx2.onnx",
    )),
    "attack": ("github", "mitre-attack/attack-stix-data", "a8db2f52eb933c9c99060c123e088b3326d3a607", (
        "enterprise-attack/enterprise-attack.json", "LICENSE.txt",
    )),
    "cyner": ("github", "aiforsec/CyNER", "37aff53bd7235605638320e0c06de2fb82847070", (
        "dataset/mitre/train.txt", "dataset/mitre/valid.txt", "dataset/mitre/test.txt", "LICENSE.txt",
    )),
    "bgl": ("github", "logpai/loghub", "dd61d0952749ee7963bde24220d1be5ede023033", (
        "BGL/BGL_2k.log", "LICENSE",
    )),
    "kev": ("github", "cisagov/kev-data", "1f882a9b12d36d6d3d0d29e6b0a02ddba7b501cb", (
        "known_exploited_vulnerabilities.json", "LICENSE",
    )),
}


def inputs(root: Path, selected: set[str] | None = None) -> dict[str, dict]:
    """Return pinned source URLs and local SHA-256 for a reproducible training run."""
    result = {}
    for name, (provider, repo, revision, files) in SOURCES.items():
        if selected is not None and name not in selected:
            continue
        base = ("https://huggingface.co/" + repo + "/resolve/" + revision if provider == "hf" else
                "https://raw.githubusercontent.com/" + repo + "/" + revision)
        entries = []
        for remote in files:
            local = root / name / (remote if provider == "hf" else Path(remote).name)
            entries.append({"url": base + "/" + remote, "path": local, "sha256": file_hash(local) if local.exists() else None})
        result[name] = {"revision": revision, "repository": repo, "files": entries}
    return result


def stage(root: Path, selected: set[str] | None = None) -> dict[str, dict]:
    """Download only fixed public input URLs and preserve snapshots without replacement."""
    def fetch(entry: dict) -> None:
        path = entry["path"]
        if path.is_file():
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_suffix(path.suffix + ".partial")
        request = Request(entry["url"], headers={"User-Agent": "X-Eye-Local-Training/3.0"})
        with urlopen(request, timeout=120) as response, temporary.open("wb") as target:
            shutil.copyfileobj(response, target, 1024 * 1024)
        temporary.replace(path)

    manifest = inputs(root, selected)
    with ThreadPoolExecutor(max_workers=3) as pool:
        list(pool.map(fetch, [entry for source in manifest.values() for entry in source["files"]]))
    result = inputs(root, selected)
    serializable = {name: {**source, "files": [{**e, "path": str(e["path"].relative_to(root))}
                                              for e in source["files"]]} for name, source in result.items()}
    json_write(root / "source-manifest.json", serializable)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--source", choices=tuple(SOURCES), action="append")
    args = parser.parse_args()
    stage(args.directory, set(args.source) if args.source else None)
