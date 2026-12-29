# Phase 3 model evaluation

Results are from the exported local model versions below. Calibration used validation data. The test examples were kept out of optimizer fitting and threshold selection.

## Cyber NER

DistilBERT int8 trained for 3 epochs using 644 training, 203 validation and 307 test sentences. Metrics use exact character span and entity type.

| Entity | Precision | Recall | F1 | Test support | Predicted |
|---|---:|---:|---:|---:|---:|
| ATTACK_TECHNIQUE | 0.0% | 0.0% | 0.0% | 9 | 4 |
| LOCATION | 75.0% | 75.0% | 75.0% | 4 | 4 |
| MALWARE | 58.6% | 61.4% | 59.9% | 189 | 198 |
| ORG | 38.8% | 24.1% | 29.7% | 108 | 67 |
| PERSON | 75.0% | 75.0% | 75.0% | 4 | 4 |
| THREAT_ACTOR | 33.3% | 11.1% | 16.7% | 9 | 3 |
| TOOL | 0.0% | 0.0% | 0.0% | 9 | 13 |
| VULNERABILITY | 64.3% | 50.0% | 56.2% | 18 | 14 |

Test micro F1 0.481 and macro F1 0.391. Validation micro F1 0.553.

PERSON, LOCATION, TOOL, THREAT_ACTOR, and ATTACK_TECHNIQUE rely on self-annotated phrase templates. CyNER supplies real-text MALWARE, ORG and VULNERABILITY labels. Unknown CyNER tags were collapsed to outside. Source splits are upstream sentence splits and do not establish document or base-pretraining independence. The table is neural span scoring before the Phase 2 CVE rule. The CVE rule has separate integration coverage.

## ATT&CK mapping

Test ranking used all 706 active Enterprise techniques. Top-1 66.7%, top-3 75.0%, top-5 83.3% across 12 annotated test paraphrases. The cutoff emitted 8 matches, including 5 correct, and refused 3/3 out-of-scope examples. The same technique labels span train and test, with different sentences. These results measure retrieval over a small set of known labels.

## Triage and anomalies

| Model | Precision | Recall | F1 | Average precision | Positive / total |
|---|---:|---:|---:|---:|---:|
| Triage | 86.4% | 87.2% | 86.8% | 94.2% | 117 / 270 |
| Isolation Forest | 25.0% | 41.7% | 31.2% | 39.9% | 24 / 400 |

Triage uses independently seeded simulated case groups and weak labels. Its test score measures agreement with the labeling policy. There are no real investigator judgments in the released training run.

Mean absolute interventional SHAP in test log-odds, from highest to lowest.

- indicator 0.886
- threat feed 0.852
- anomaly 0.832
- entity count 0.665
- rarity 0.445
- attack link 0.433
- log frequency 0.149
- has time 0.022

The anomaly forest fitted 1103 normal rows in the first chronological BGL block. The final block has alert tags for system faults. An always-normal predictor reaches 94.0% accuracy there, compared with 89.0% for the forest. The separate passive authentication, transfer, rename and process rules are regression tested. BGL results do not estimate accuracy on security incidents or on those rules.

## Extractive summary and evidence Q&A

Salience test F1 1.000 across 7 labeled snippets. Exact citation coverage 100.0% across 4 selected sentences. Exact quotation confirms traceability, while omitted evidence and misleading source text remain possible.

Q&A correctly selected the labeled source for 2/6 answerable questions. Refusal accuracy was 100.0% on 6 unanswerable questions. Citation coverage on emitted answers was 100.0%. These are small authored cases. Refusal performance against ambiguous or misleading real evidence is unverified.

## Model registry

| Name | Version | Training data SHA-256 | Date (UTC) |
|---|---|---|---|
| attack-mapper | aedb2bb3b905caa67269 | 7f6228324934a032796b00a3a443bf351b3ebb0eb18c62b113640e0f749b15ad | 2026-12-14 |
| cyber-ner | 1b3a4b0ff7335d0e08b7 | 53a2afd934d7a097241867c631a6c0ce752cbfa07e23865419241b429f258e05 | 2026-12-14 |
| evidence-rag | 2fd76bdf0cba6b3c97ea | 2d53684f13839e13c39da44b0de93ed2dab73cef83143fa085d360bf58459f99 | 2026-12-14 |
| evidence-triage | b277144fc0170a64863b | dd053d8e7a1cdfab48c4c8385ee5b0127ec47d629687706e9a443dc65b2b4efd | 2026-12-14 |
| extractive-summary | 0b9d51f9ad27bacd97fa | 4db67223bcea8bc36f72dda47952c52897d08281456fc87bb9470f4dc78baaeb | 2026-12-14 |
| log-anomaly | 186d578c86cbd1311fad | 5d0b94f54e429b9361304d71ef78713c6372b1ec3484551494bcc606661bf319 | 2026-12-14 |

Citation post-checks compare artifact ID, original hashes, location and exact source spans. For summaries and Q&A the displayed statement is itself the cited source span. Classification and anomaly claims are labeled as inferences.

The evaluation is a prototype assessment. Use investigator review and local operational validation before relying on model scores.

## Release verification

December 14, 2026. A 15.8 GiB Windows workstation ran the bundled models with ONNX Runtime's CPU provider. The complete suite passed 24 tests, including the inherited Phase 2 OCR, MSG, and EVTX tests. The Phase 3 test exercised local CPU inference with Python network resolution and connection calls blocked, evidence re-verification, case permissions, exact citation validation, unsupported-question refusal, original-byte tampering, and feedback storage. Two dependency warnings came from the inherited test-client and Windows libmagic packages.

A browser DOM smoke test against the live loopback API rendered a cited answer, displayed “Insufficient evidence” for an unsupported question, showed a vulnerability observation, and saved investigator feedback.
