# Extractive summarization

Logistic sentence salience model fed by artifact relevance, extraction type, date availability, lexical salience and length. The final value is the source span itself.

## Training data

Uses authored briefing selections with separate synthetic case folds. No private evidence or hosted text-generation model is used to fit the release weights.

## Evaluation

Selection precision and recall use a small labeled set. Citation coverage checks source IDs and exact excerpts. A complete citation does not establish that an excerpt is truthful, representative or sufficient.

## Use and limits

Read the underlying artifact before making case conclusions. A briefing can omit important context or emphasize repetitive observations.

[Saved model](../models/summary/model.json) · [Evaluation](../EVALUATION.md) · [Versioned registry](../models/registry.json) · [Data terms](../README.md#data-and-licenses)
