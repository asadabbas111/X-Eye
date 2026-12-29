# Case-link model

The locally fitted logistic model returns a 0–100 score for an evidence-backed pair of cases. The portable JSON stores its coefficient vector, intercept, training date, training data hash and model identity. [Saved model](../xeye_graph/link-model.json)

The training corpus combines disjoint seeded synthetic groups and curated public campaign pairs. Public labels use X-Eye-authored summaries with a primary source URL per record. A positive label means two reports describe the same named ecosystem or operation. Across-group pairs are distinct-operation controls. The bundled model contains no investigator feedback. The local training command can add consensus labels from reviews. [Public label manifest](../xeye_graph/public-labels.json)

Every displayed feature points to two source items. The feature gate can abstain when evidence is sparse. Test results count abstention as a false negative when the ground truth is positive. Scores are primarily estimated on synthetic conditions. The small public test contains two positive pairs. [Evaluation data](../knowledge/phase5-model-evaluation.json) · [Scoring and risks](../PHASE5-SCORING.md)
