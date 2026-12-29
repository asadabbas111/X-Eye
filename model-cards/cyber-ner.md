# Cyber NER

DistilBERT base uncased with the last encoder block and a BIO output head fine-tuned. The released int8 graph consumes up to 96 tokens per chunk. Token labels are decoded to exact original character coordinates.

## Training data

CyNER MITRE sentences provide MALWARE, ORG and VULNERABILITY labels. Generated self-annotations use public ATT&CK names, CISA KEV CVEs and fictional/person/place templates. Generated name pools are disjoint between folds. The sampler retains the upstream CyNER split and removes exact normalized duplicates. It cannot establish document-level grouping or pretraining independence.

## Evaluation

Strict character-span metrics use the exported int8 graph. Phase 2 CVE rules are applied separately. Entity cues are uneven across labels and a named group or person in an artifact does not establish involvement or attribution.

## Use and limits

Use the cited text to accept, reject or refine each mention. The release can confuse locations and organizations and miss names outside its annotation patterns.

[Saved model](../models/ner/model.onnx) · [Evaluation](../EVALUATION.md) · [Versioned registry](../models/registry.json) · [Data terms](../README.md#data-and-licenses)
