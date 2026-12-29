# Evidence triage

Balanced logistic regression over eight local numeric features. JSON coefficients avoid deserializing executable model code. Explanations use independent-feature interventional SHAP in log-odds. The explanation baseline is the training feature mean.

## Training data

Trains on simulated weak-label artifact feature vectors from separately seeded training, validation and test case groups. CISA KEV is a pinned keyless reference snapshot used as an input feature. The packaged fit includes zero investigator feedback rows.

## Evaluation

Holdout metrics quantify agreement with the synthetic weak-label procedure. They do not measure investigator acceptance in real cases. Unmeasured correlation among input features limits marginal SHAP interpretation.

## Use and limits

Use for review order. Store feedback through the case API and evaluate a new local fit before promotion.

[Saved model](../models/triage/model.json) · [Evaluation](../EVALUATION.md) · [Versioned registry](../models/registry.json) · [Data terms](../README.md#data-and-licenses)
