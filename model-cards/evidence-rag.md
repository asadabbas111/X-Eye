# Evidence Q&A

Quantized MiniLM and case-local FAISS IndexFlatIP retrieval. Logistic acceptance uses cosine similarity, lexical coverage and anchor support. The answer is a verbatim source excerpt. Explicit gates withhold unsupported, causal, ambiguous or out-of-scope candidates.

## Training data

Uses distinct synthetic training, validation and test cases with an answerable question and an unsupported comparison for each case. Automatic threshold selection uses only validation cases.

## Evaluation

Report correct source selection, refusal accuracy, answer recall and citation coverage. The small holdout missed several answerable questions. It cannot estimate robustness to indirect questions, multilingual evidence or misleading source content.

## Use and limits

Treat insufficient evidence as an abstention limited to selected verified artifacts. The cited excerpt is the item for the investigator to read, and no new narrative is generated.

[Saved model](../models/rag/model.json) · [Evaluation](../EVALUATION.md) · [Versioned registry](../models/registry.json) · [Data terms](../README.md#data-and-licenses)
