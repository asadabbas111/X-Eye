# Log anomaly detection

Isolation Forest with passive case rules. The exported tree paths are evaluated numerically. Rule-triggered burst findings cite all five supporting located records. The statistical score and rule review scores are separate outputs.

## Training data

Loghub BGL 2k 60/20/20 contiguous chronological split. Stage-labelled non-alert rows are used for fitting. Alert labels and the severity column are excluded from the features. The full log records stay out of the distributed bundle.

## Evaluation

BGL contains system faults, not a set of labeled cyber incidents. The unsupervised model’s precision and recall on the later alert block are low. Authentication, transfer, rename and process rules have synthetic regression tests only.

## Use and limits

Use for prioritization with local validation. The default off-hours window is defined in UTC, and legitimate changes often generate outliers. Review Loghub terms before operational deployment.

[Saved model](../models/anomaly/model.json) · [Evaluation](../EVALUATION.md) · [Versioned registry](../models/registry.json) · [Data terms](../README.md#data-and-licenses)
