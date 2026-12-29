"""Write the release evaluation report from validated model registries."""

from __future__ import annotations

import argparse
from pathlib import Path

from .engine import load_registry


def percentage(value: float | None) -> str:
    """Render rates consistently and preserve an undefined denominator."""
    return "N/A" if value is None else f"{100 * value:.1f}%"


def evaluation_markdown(models: dict) -> str:
    """Report labeled metrics, sample support and known scope limitations."""
    ner = models["cyber-ner"]["metrics"]
    attack = models["attack-mapper"]["metrics"]
    triage = models["evidence-triage"]["metrics"]
    anomaly = models["log-anomaly"]["metrics"]
    summary = models["extractive-summary"]["metrics"]
    qa = models["evidence-rag"]["metrics"]
    lines = [
        "# Phase 3 model evaluation", "",
        "Results are from the exported local model versions below. Calibration used validation data. "
        "The test examples were kept out of optimizer fitting and threshold selection.", "",
        "## Cyber NER", "",
        f"DistilBERT {ner['profile']} trained for {ner['epochs']} epochs using "
        f"{ner['rows']['train']} training, {ner['rows']['validation']} validation and "
        f"{ner['rows']['test']} test sentences. Metrics use exact character span and entity type.", "",
        "| Entity | Precision | Recall | F1 | Test support | Predicted |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for label, metrics in ner["test"]["entities"].items():
        lines.append(f"| {label} | {percentage(metrics['precision'])} | {percentage(metrics['recall'])} | "
                     f"{percentage(metrics['f1'])} | {metrics['support']} | {metrics['predicted']} |")
    test = ner["test"]
    lines.extend([
        "",
        f"Test micro F1 {test['micro']['f1']:.3f} and macro F1 {test['macro_f1']:.3f}. "
        f"Validation micro F1 {ner['validation']['micro']['f1']:.3f}.",
        "",
        "PERSON, LOCATION, TOOL, THREAT_ACTOR, and ATTACK_TECHNIQUE rely on self-annotated phrase templates. "
        "CyNER supplies real-text MALWARE, ORG and VULNERABILITY labels. Unknown CyNER tags were collapsed to outside. "
        "Source splits are upstream sentence splits and do not establish document or base-pretraining independence. "
        "The table is neural span scoring before the Phase 2 CVE rule. The CVE rule has separate integration coverage.",
        "", "## ATT&CK mapping", "",
        f"Test ranking used all {attack['catalog_size']} active Enterprise techniques. "
        f"Top-1 {percentage(attack['test']['top1'])}, top-3 {percentage(attack['test']['top3'])}, "
        f"top-5 {percentage(attack['test']['top5'])} across {attack['test']['positive']} annotated test paraphrases. "
        f"The cutoff emitted {attack['test']['emitted']} matches, including {attack['test']['correct_emitted']} correct, "
        f"and refused {attack['test']['out_of_scope_refused']}/{attack['test']['out_of_scope']} "
        "out-of-scope examples. The same technique labels span train and test, with different sentences. "
        "These results measure retrieval over a small set of known labels.",
        "", "## Triage and anomalies", "",
        "| Model | Precision | Recall | F1 | Average precision | Positive / total |",
        "|---|---:|---:|---:|---:|---:|",
    ])
    for label, values in (("Triage", triage["test"]), ("Isolation Forest", anomaly["test"])):
        lines.append(f"| {label} | {percentage(values['precision'])} | {percentage(values['recall'])} | "
                     f"{percentage(values['f1'])} | {percentage(values.get('average_precision'))} | "
                     f"{values['positive']} / {values['n']} |")
    importance = sorted(triage["mean_abs_shap"].items(), key=lambda item: -item[1])
    lines.extend([
        "", "Triage uses independently seeded simulated case groups and weak labels. "
        "Its test score measures agreement with the labeling policy. There are no real investigator judgments in the released training run.",
        "", "Mean absolute interventional SHAP in test log-odds, from highest to lowest.",
        "", *[f"- {label.replace('_', ' ')} {value:.3f}" for label, value in importance],
        "", f"The anomaly forest fitted {anomaly['train_normals']} normal rows in the first chronological BGL block. "
        "The final block has alert tags for system faults. An always-normal predictor reaches "
        f"{percentage(1 - anomaly['test']['positive'] / anomaly['test']['n'])} accuracy there, "
        f"compared with {percentage(anomaly['test']['accuracy'])} for the forest. "
        "The separate passive authentication, transfer, rename and process rules are regression tested. "
        "BGL results do not estimate accuracy on security incidents or on those rules.",
        "", "## Extractive summary and evidence Q&A", "",
        f"Salience test F1 {summary['test']['f1']:.3f} across {summary['test']['n']} labeled snippets. "
        f"Exact citation coverage {percentage(summary['test']['citation_coverage'])} across "
        f"{summary['test']['sentences_selected']} selected sentences. Exact quotation confirms traceability, "
        "while omitted evidence and misleading source text remain possible.",
        "",
        f"Q&A correctly selected the labeled source for {qa['test']['correct_answers']}/{qa['test']['positive']} "
        f"answerable questions. Refusal accuracy was {percentage(qa['test']['refusal_accuracy'])} on "
        f"{qa['test']['n'] - qa['test']['positive']} unanswerable questions. "
        f"Citation coverage on emitted answers was {percentage(qa['test']['citation_coverage'])}. "
        "These are small authored cases. Refusal performance against ambiguous or misleading real evidence is unverified.",
        "", "## Model registry", "",
        "| Name | Version | Training data SHA-256 | Date (UTC) |",
        "|---|---|---|---|",
    ])
    for name, entry in sorted(models.items()):
        lines.append(f"| {name} | {entry['version']} | {entry['training_data_sha256']} | {entry['trained_at'][:10]} |")
    lines.extend([
        "", "Citation post-checks compare artifact ID, original hashes, location and exact source spans. "
        "For summaries and Q&A the displayed statement is itself the cited source span. "
        "Classification and anomaly claims are labeled as inferences.",
        "", "The evaluation is a prototype assessment. Use investigator review and local operational validation before relying on model scores.",
    ])
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("model_bundle", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    args.output.write_text(evaluation_markdown(load_registry(args.model_bundle)), encoding="utf-8")
