# ATT&CK mapping

MiniLM sentence embeddings pair active Enterprise technique descriptions with a trained ridge-residual alignment projection. Ranking uses cosine against the complete active catalog. High-scoring candidates are shown with the MITRE reference and an evidence excerpt.

## Training data

Uses one pinned Enterprise STIX JSON snapshot and consent-free authored defensive paraphrases. Each technique has one fitting observation, a different calibration observation and a distinct held-out observation. Out-of-scope cases are authored negatives.

## Evaluation

Top-k is raw ranking before the emission cutoff. The cutoff is selected on validation out-of-scope similarities. The test includes few labels and few out-of-scope examples. Similarity favors some related descriptions and can confuse adjacent techniques.

## Use and limits

Review the candidate in its investigative context. A technique match is a labeled hypothesis, and it cannot identify a responsible actor.

[Saved model](../models/attack/matrix.npz) · [Evaluation](../EVALUATION.md) · [Versioned registry](../models/registry.json) · [Data terms](../README.md#data-and-licenses)
