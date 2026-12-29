# X-Eye Phase 3

An offline analysis engine for the Phase 2 evidence workbench. The release includes six trained model artifacts, versioned training code, a reference evaluation, and local CPU inference. Observations remain in the Phase 2 Artifacts view. Phase 3 displays its interpretations as **inferences** and quotes the exact source span for every summary sentence and Q&A answer.

## What shipped

| Component | Model and output |
|---|---|
| Cyber NER | DistilBERT fine-tuned in its final encoder block and token-classification head. It predicts eight entity classes. Phase 2 CVE checks add exact vulnerability candidates and supported identifier rules veto conflicting spans. |
| ATT&CK mapping | Local SentenceTransformers MiniLM embeddings of the MITRE Enterprise STIX snapshot, with an X-Eye-trained residual semantic adapter. Results include the technique ID, score, candidate alternatives and source citation. |
| Triage | Logistic regression over artifact type, occurrence frequency, authorized-case rarity, entities, timestamp availability, anomaly score, CISA KEV matches and ATT&CK similarity. The UI displays interventional linear SHAP contributions on the log-odds scale and records investigator feedback. |
| Log anomalies | Isolation Forest plus passive rules for UTC off-hours activity, repeated login failures, large transfer counts, executable-extension renames and rare process records. Each finding lists its source log lines or located event fields. |
| Summary | Trained extractive salience ranker. Each displayed sentence is a verbatim artifact span. |
| Evidence Q&A | Case-scoped MiniLM embeddings and local FAISS exact retrieval. A trained acceptance model combines semantic similarity, lexical support and exact identifiers. Explicit refusal gates cover unsupported requests, missing anchors and ambiguous candidates. |

Public training-input staging requires a connection. The released inference path loads local ONNX, tokenizer and JSON files and runs offline without API keys. The supplied int8 package uses quantized DistilBERT and MiniLM on CPU. FP32 training/export options are available for comparison. Summary and Q&A use extractive source quotes.

## Set up and run

Use Python 3.12 on Windows x64 or a compatible Linux/macOS CPU build. Set up the Phase 2 native evidence prerequisites if needed. The original Phase 2 README is included as `PHASE2.md`. For a disconnected computer, prepare a wheelhouse on a connected machine of the same OS, CPU architecture and Python version.

    python -m pip wheel --wheel-dir wheelhouse -r requirements-ai.txt -r requirements-dev.txt

In a virtual environment on the offline computer, install from that wheelhouse.

    python -m pip install --no-index --find-links wheelhouse -r requirements-ai.txt -r requirements-dev.txt
    python -m xeye_ai verify-models

The release contains the trained `models/` bundle. `XEYE_MODELS_DIR` can point at a different complete bundle. Use the same `XEYE_DATA_DIR` in all processes. To migrate an existing Phase 2 workspace, stop its running processes, take a verified backup, and point the Phase 3 processes at that directory. Migration `004_local_analysis.sql` adds the analysis queue, registry, artifact references and feedback, with an index for authorized-case rarity.

Create a local administrator only for a new data directory.

    python -m xeye add-user custodian --admin

Run each long-lived command in its own terminal.

    python -m uvicorn xeye.api:app --host 127.0.0.1 --port 8000
    python -m xeye worker
    python -m xeye_ai worker

Open [the local workbench](http://127.0.0.1:8000). After evidence processing, open a case and use **Analyze evidence**, **Summarize**, or the question box. The local worker reports progress. Investigators and custodians can run analysis, view results and record relevance feedback. Reviewer access remains restricted to the existing evidence views. For bounded jobs, submit a citation-scoped analysis through the API using a list of artifact IDs.

### API

| Route | Purpose |
|---|---|
| `POST /api/cases/{case_id}/ai` | Queue `analysis`, `summary` or `qa`. Supply `question` for Q&A and optional `artifact_ids`. |
| `GET /api/cases/{case_id}/ai` | Paginated run history. |
| `GET /api/ai/runs/{run_id}` | Progress, status, model versions, snapshot digest and checked claims. |
| `PUT /api/ai/runs/{run_id}/feedback` | Record `artifact_id` and Boolean `relevant` for a triage claim. |
| `GET /api/ai/models` | Registered model versions and evaluation metadata after the worker starts. |

A worker re-verifies the original SHA-256 and MD5 before using its artifacts. It excludes unavailable originals and reports excluded evidence IDs. A run selects at most 240 current artifacts from 24 original receipts. The UI reports when this scope is capped. Within that selection, NER examines up to 120 chunks, ATT&CK and summary up to 320, and Q&A up to 512. Rarity uses only cases visible to the requesting investigator. The run is attributable to that investigator in the custody ledger. Each claim stores the artifact ID, receipt, source hashes, original locator, exact quote and character span, model, version and score type. Refusals return `insufficient_evidence` with an empty claims list.

## Reproduce training and evaluation

Use the training environment when refitting models. Training can run on CPU; the NER notebook also supports a free Colab GPU.

    python -m pip install -r requirements-train.txt
    python -m xeye_ai.bootstrap training-inputs
    python -m xeye_ai.train_ner training-inputs trained-ner --epochs 3 --threads 4
    python -m xeye_ai.train_semantic training-inputs trained-semantic --threads 2
    python -m xeye_ai.train_statistics training-inputs trained-statistics
    python -m xeye_ai.assemble rebuilt-models trained-ner trained-semantic trained-statistics
    python -m xeye_ai.evaluation rebuilt-models rebuilt-evaluation.md

Independent trainers preserve separate registries so they can be run independently. Use a new output directory when changing a profile. `--profile fp32` uses the floating-point export path. The default CPU package ships the upstream quantized MiniLM embedding graph and X-Eye-trained local mapper and RAG acceptance models. The DistilBERT graph contains X-Eye fine-tuned weights. The [six notebooks](notebooks) invoke the same scripts and print that component’s held-out metrics. The [model cards](model-cards) describe each model’s file, training data and operating limits.

Feed snapshot and model updates are explicit connected setup operations. To refit triage with local judgments, export numeric vectors and labels after obtaining participant consent and permission to reuse the investigation's derived data.

    python -m xeye_ai export-feedback feedback.json
    python -m xeye_ai.train_statistics training-inputs trained-statistics-feedback --component triage --feedback feedback.json

The feedback export contains numeric features and relevance labels. Its intended destination is local retraining. Keep a candidate triage model and its feedback-derived evaluation in a separate bundle before promoting it.

### Data and licenses

| Source | Use | Terms and split |
|---|---|---|
| CyNER MITRE annotations | Real-text NER examples for Malware, Organization and Vulnerability | MIT repository distribution. Uses capped upstream train, validation and test splits; exact duplicate sentences are excluded across folds. See the included attribution. |
| MITRE ATT&CK STIX | Active technique descriptions, public entity names, and ranked reference catalog | MITRE royalty-free terms, including reproduction notice and license. The catalog is pinned; terms and attribution are in `notices/`. |
| CISA Known Exploited Vulnerabilities | Offline CVE snapshot and public CVE names for NER training examples | CC0 1.0, with revision and hash tracked. A catalog hit is context for review. |
| Loghub BGL 2k | Labeled system alert research evaluation and Isolation Forest training | Free research/academic terms requiring citation. Chronological 60/20/20 split; fitting uses normal messages from the first block. The release distributes model weights and statistics. Review the applicable terms for operational use or retrain on an appropriately licensed dataset. |
| X-Eye authored annotations | Added entity labels and grouped paraphrases, simulated triage cases, extractive summaries and answer/refusal tests | CC0 1.0 for the authored annotations and synthetic scenarios. Splits are defined in code. These labels are prototype development data. |
| DistilBERT and MiniLM | Public base weights and tokenizers | Apache 2.0. Exact model revisions are in the bootstrap script and the registry. |

The training manifest records exact revisions, source URLs and SHA-256 digests. [Training source manifest](TRAINING_SOURCES.json), [Detailed notices](notices/ATTRIBUTION.md)

## Tests and performance

    python -m pytest -q
    python -m xeye_ai verify-models

The inherited EVTX, MSG and OCR tests describe their optional local fixtures in `PHASE2.md`. The Phase 3 integration test uses the released models, exercises database and custody lineage, tests positive and negative Q&A paths, verifies case authorization, and checks feedback persistence. [Measured metrics and limitations](EVALUATION.md)

With `C` chunks each of at most `T` tokens and hidden size `H`, each fixed-depth transformer pass costs roughly `O(C(T²H + TH²))`. The local FAISS flat index stores `O(CD)` floats and inspects `O(CD)` values per query for dimension `D`, plus shortlist selection. ATT&CK compares selected chunks against `K` active technique vectors with `O(CKD)` inner-product work. Triage is `O(NP)` after case count lookups for `N` artifacts and `P` features. The anomaly trees cost `O(N·trees·depth)` plus temporal sorting. The previous phase's source re-verification and original-byte I/O still apply.

Scores are candidate rankings and extraction confidence estimates. Names and technique matches require human verification. A correct citation proves traceability to an artifact span. It does not establish that the contents are factually correct. Isolation Forest test recall and NER F1 are limited. The release retains conservative Q&A refusal and reports missed answerable questions. Case selection limits can also hide relevant artifacts. Windows x64 was exercised for the release; other CPU targets should verify their wheelhouse and run the supplied tests.

The next phase awaits approval.
