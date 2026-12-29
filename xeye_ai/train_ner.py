"""Fine-tune DistilBERT for eight evidence entity categories."""

from __future__ import annotations

import argparse
import hashlib
import random
from collections import Counter
from pathlib import Path

import torch
from torch.nn import functional as F
from transformers import AutoModelForTokenClassification, AutoTokenizer

from .common import LABELS, TYPES, digest, file_hash, json_read, json_write, spans
from .onnx_cpu import CpuModel
from .training_common import copy_tokenizer, export_onnx, register

CYNER_MAP = {"Malware": "MALWARE", "Organization": "ORG", "Vulnerability": "VULNERABILITY"}
GROUP_NAMES = {
    "PERSON": ["Avery Sato", "Nura Shah", "Rowan Rivers", "Morgan Chen", "Taylor Noor", "Jules Neri",
               "Casey Li", "Dara Ivers", "Eden Shah", "Riley Arif", "Gale James", "Micah Awan",
               "Kai Mercer", "Sid Lane", "Jun Park", "Sam Barton", "Indra Aki", "Ari Noel"],
    "ORG": ["Pickwick Logistics", "Beacon Library", "Kestrel Transport", "Westbridge Credit",
            "Evergreen Schools", "Juniper Health", "Lark Museum", "Granite Grocers", "Coastal Water",
            "Topaz Builders", "Stonewell University", "Eastwind Electric", "Ridgefield Media",
            "Cedarbank Group", "Atlas Transit", "Crescent Aviation", "Meadow Staffing", "Vale Finance"],
    "LOCATION": ["Karachi", "Dublin", "Buenos Aires", "Taipei", "Auckland", "Cairo", "Stockholm",
                 "Colombo", "Toronto", "Muscat", "Kyoto", "Lisbon", "Antwerp", "Nairobi",
                 "Seoul", "Lahore", "Helsinki", "Osaka"],
}
TEMPLATES = {
    "train": (
        "The analyst listed {name} in the report under {hint}.",
        "The {hint} recorded in this review was {name}.",
        "Additional notes identified the {hint} as {name}.",
        "The evidence index names {name} as the {hint}.",
    ),
    "validation": ("The case review identified {hint} {name}.", "For this {hint}, the report names {name}."),
    "test": ("A reviewer mentioned {name} while comparing records for this {hint}.",
             "An observation connected the {hint} entry with {name}."),
}
HINTS = {
    "PERSON": "person", "ORG": "organization", "LOCATION": "location", "MALWARE": "malware",
    "THREAT_ACTOR": "threat actor", "TOOL": "tool", "VULNERABILITY": "vulnerability",
    "ATTACK_TECHNIQUE": "attack technique",
}


def _partition(name: str) -> str:
    number = int(hashlib.sha256(name.casefold().encode()).hexdigest()[:8], 16) % 10
    return "train" if number < 7 else "validation" if number < 9 else "test"


def _cyner(path: Path) -> list[tuple[str, list[tuple[int, int, str]]]]:
    result = []
    for block in path.read_text(encoding="utf-8").split("\n\n"):
        text, entities = "", []
        for line in block.splitlines():
            items = line.split()
            if len(items) < 2:
                continue
            token, tag = items[0], items[-1]
            lower = len(text) + bool(text)
            text = (text + " " if text else "") + token
            if "-" not in tag or tag[2:] not in CYNER_MAP:
                continue
            label = CYNER_MAP[tag[2:]]
            if tag.startswith("I-") and entities and entities[-1][2] == label and entities[-1][1] == lower - 1:
                entities[-1] = (entities[-1][0], len(text), label)
            else:
                entities.append((lower, len(text), label))
        if len(text) > 5 and len(text) < 900:
            result.append((text, entities))
    return result


def training_data(root: Path, seed: int) -> tuple[dict, dict]:
    """Merge public CyNER splits and separately grouped disjoint self-annotated spans."""
    rng = random.Random(seed)
    groups = {key: list(values) for key, values in GROUP_NAMES.items()}
    object_types = {"malware": "MALWARE", "tool": "TOOL", "attack-pattern": "ATTACK_TECHNIQUE", "intrusion-set": "THREAT_ACTOR"}
    for node in json_read(root / "attack/enterprise-attack.json")["objects"]:
        kind = object_types.get(node.get("type"))
        name = node.get("name", "").strip()
        if kind and len(name) >= 4 and len(name) <= 60 and not node.get("revoked") and not node.get("x_mitre_deprecated"):
            groups.setdefault(kind, []).append(name)
    groups["VULNERABILITY"] = [
        v["cveID"] for v in json_read(root / "kev/known_exploited_vulnerabilities.json")["vulnerabilities"]
        if "cveID" in v
    ]
    authored: dict[str, list] = {split: [] for split in TEMPLATES}
    counts = {"train": 28, "validation": 7, "test": 9}
    seen_names = set()
    for label in TYPES:
        names = sorted(set(groups[label]), key=lambda name: (name.casefold(), name))
        rng.shuffle(names)
        partitions: dict[str, list[str]] = {split: [] for split in TEMPLATES}
        if label in GROUP_NAMES:
            for index, name in enumerate(names):
                split = "train" if index < 11 else "validation" if index < 14 else "test"
                partitions[split].append(name)
        else:
            for name in names:
                partitions[_partition(name)].append(name)
        for split, chosen in partitions.items():
            available = []
            for name in chosen:
                if name.casefold() not in seen_names:
                    seen_names.add(name.casefold())
                    available.append(name)
            if not available:
                continue
            for index in range(counts[split]):
                name = available[index % len(available)]
                text = TEMPLATES[split][index % len(TEMPLATES[split])].format(name=name, hint=HINTS[label])
                start = text.index(name)
                authored[split].append((text, [(start, start + len(name), label)]))
    result = {}
    seen = set()
    cyner_counts = {}
    for split, filename, limit in (("train", "train.txt", 420), ("validation", "valid.txt", 150), ("test", "test.txt", 250)):
        path = root / "cyner" / filename
        source = _cyner(path)
        rng.shuffle(source)
        eligible = []
        for text, entities in source:
            identity = " ".join(text.casefold().split())
            if identity not in seen:
                seen.add(identity)
                eligible.append((text, entities))
        positives = [row for row in eligible if row[1]]
        negatives = [row for row in eligible if not row[1]]
        selected = positives[: int(limit * .8)] + negatives[: int(limit * .2)]
        result[split] = list(dict.fromkeys((text, tuple(entities)) for text, entities in selected + authored[split]))
        rng.shuffle(result[split])
        cyner_counts[split] = len(selected)
    return result, {"cyner_rows": cyner_counts, "sets_sha256": {key: digest(rows) for key, rows in result.items()},
                    "sources": {str(path.relative_to(root)): file_hash(path) for path in (
                        root / "cyner/train.txt", root / "cyner/valid.txt", root / "cyner/test.txt",
                        root / "attack/enterprise-attack.json", root / "kev/known_exploited_vulnerabilities.json",
                        root / "distilbert/model.safetensors",
                    )}}


def tokens_for(tokenizer, text, annotations, length):
    obj = tokenizer(text, max_length=length, truncation=True, return_offsets_mapping=True)
    labels = []
    matched = set()
    for left, right in obj.pop("offset_mapping"):
        tag = "O"
        if left == right:
            labels.append(-100)
            continue
        for index, (start, end, category) in enumerate(annotations):
            if left < end and right > start:
                tag = ("I-" if index in matched else "B-") + category
                matched.add(index)
                break
        labels.append(LABELS.index(tag))
    obj["labels"] = labels
    return obj


def _batches(rows, tokenizer, batch_size, device):
    for start in range(0, len(rows), batch_size):
        group = rows[start:start + batch_size]
        padded = tokenizer.pad([{k: v for k, v in sample.items() if k != "labels"} for sample in group],
                               padding=True, return_tensors="pt")
        width = padded["input_ids"].shape[1]
        labels = torch.tensor([sample["labels"] + [-100] * (width - len(sample["labels"])) for sample in group])
        yield {key: value.to(device) for key, value in padded.items()}, labels.to(device)


def entity_metrics(golds, predictions, thresholds):
    counts = {label: Counter() for label in TYPES}
    for gold, predicted in zip(golds, predictions):
        truth = set(gold)
        observed = {(start, end, label) for start, end, label, confidence in predicted if confidence >= thresholds[label]}
        for start, end, label in truth | observed:
            point = (start, end, label)
            counts[label]["tp" if point in truth and point in observed else "fn" if point in truth else "fp"] += 1

    def summary(counter):
        tp, fp, fn = (counter[key] for key in ("tp", "fp", "fn"))
        return {"precision": tp / max(1, tp + fp), "recall": tp / max(1, tp + fn),
                "f1": 2 * tp / max(1, 2 * tp + fp + fn), "support": tp + fn, "predicted": tp + fp}

    micro = sum(counts.values(), Counter())
    entity = {label: summary(count) for label, count in counts.items()}
    return {"micro": summary(micro), "entities": entity, "macro_f1": sum(row["f1"] for row in entity.values()) / len(entity)}


class TokenExport(torch.nn.Module):
    """ONNX-compatible contract for DistilBERT logits."""

    def __init__(self, base):
        super().__init__()
        self.base = base

    def forward(self, input_ids, attention_mask):
        return self.base(input_ids=input_ids, attention_mask=attention_mask, return_dict=False)[0]


def run(root: Path, output: Path, profile: str, epochs: int, threads: int, device: str) -> None:
    """Train, quantize and evaluate the exact CPU artifacts delivered to the runtime."""
    torch.set_num_threads(threads)
    torch.manual_seed(23)
    rng = random.Random(23)
    split, provenance = training_data(root, 23)
    model_path = root / "distilbert"
    tokenizer = AutoTokenizer.from_pretrained(model_path, local_files_only=True)
    model = AutoModelForTokenClassification.from_pretrained(
        model_path, num_labels=len(LABELS), local_files_only=True, attn_implementation="eager",
        id2label=dict(enumerate(LABELS)), label2id={name: index for index, name in enumerate(LABELS)},
    ).to(device)
    for parameter in model.distilbert.parameters():
        parameter.requires_grad = False
    for parameter in model.distilbert.transformer.layer[-1].parameters():
        parameter.requires_grad = True
    optimizer = torch.optim.AdamW((p for p in model.parameters() if p.requires_grad), lr=8e-5)
    converted = [tokens_for(tokenizer, text, labels, 96) for text, labels in split["train"]]
    class_weights = torch.tensor([0.4] + [1.5 if label.startswith("I-") else 1.0 for label in LABELS[1:]], device=device)
    for epoch in range(epochs):
        model.train()
        rng.shuffle(converted)
        losses = []
        for batch, labels in _batches(converted, tokenizer, 16, device):
            optimizer.zero_grad(set_to_none=True)
            logits = model(**batch).logits
            loss = F.cross_entropy(logits.flatten(0, 1), labels.flatten(), weight=class_weights, ignore_index=-100)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            optimizer.step()
            losses.append(float(loss.detach()))
        print(f"NER epoch {epoch + 1}: loss={sum(losses) / len(losses):.3f}", flush=True)
    output_dir = output / "ner"
    copy_tokenizer(model_path, output_dir)
    onnx = export_onnx(TokenExport(model), output_dir / "model.onnx", 96, profile, "logits")
    actual = CpuModel(onnx, output_dir / "tokenizer.json", 96, threads)
    validation = split["validation"]
    test = split["test"]
    val_gold = [row[1] for row in validation]
    val_pred = [spans(*batch) for batch in actual.ner([row[0] for row in validation])]
    thresholds = {}
    for label in TYPES:
        candidates = [0.22, 0.35, 0.48, 0.60, 0.72, 0.85]
        measures = [(entity_metrics(val_gold, val_pred, {key: threshold for key in TYPES})["entities"][label], threshold)
                    for threshold in candidates]
        thresholds[label] = max(measures, key=lambda item: (item[0]["f1"], item[0]["precision"], -item[1]))[1]
    test_gold = [row[1] for row in test]
    test_pred = [spans(*batch) for batch in actual.ner([row[0] for row in test])]
    metrics = {"validation": entity_metrics(val_gold, val_pred, thresholds),
               "test": entity_metrics(test_gold, test_pred, thresholds), "rows": {name: len(rows) for name, rows in split.items()},
               "profile": profile, "epochs": epochs}
    json_write(output_dir / "config.json", {"label_thresholds": thresholds, "max_tokens": 96, "profile": profile})
    register(output, "cyber-ner", ["ner/model.onnx", "ner/tokenizer.json", "ner/config.json"],
             provenance, metrics, ["Apache-2.0 DistilBERT", "MIT CyNER", "MITRE ATT&CK terms", "CISA KEV CC0"])
    print("NER test micro F1:", round(metrics["test"]["micro"]["f1"], 4), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--epochs", type=int, default=3)
    parser.add_argument("--threads", type=int, default=3)
    parser.add_argument("--device", choices=("cpu", "cuda"), default="cpu")
    parser.add_argument("--profile", choices=("fp32", "int8"), default="int8")
    args = parser.parse_args()
    run(args.inputs, args.output, args.profile, args.epochs, args.threads, args.device)
