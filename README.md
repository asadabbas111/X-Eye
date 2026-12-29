# X-Eye

A local digital forensics workbench with offline AI assistance. Create a case,
upload evidence, inspect extracted records, review cited findings and export a
case report. No paid AI service or API key is required for local analysis.

## Start here

Read **[INSTALL_GUIDE.txt](INSTALL_GUIDE.txt)** for commands and copyable prompts
you can give to a coding assistant. Installation downloads dependencies once.
The trained runtime models are included in `models/`.
The Windows setup script uses `constraints-windows-py312.txt` to reproduce the
tested dependency versions.

### Windows: documents, archives, local AI and process minidumps

Install Git and Python 3.12, download or clone this repository, then open
PowerShell in its root. A short folder such as `C:\Projects\X-Eye` avoids
Windows path length limits in external tools and nested working files:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\Setup-XEye.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\Start-XEye.ps1
```

Open <http://127.0.0.1:8000/>. The first start creates a unique local account.
Read `.xeye-local/access.json` on your own computer for its login. Keep that file
and the vault key private. Stop with `./Start-XEye.ps1 -Stop` or restart with
`./Start-XEye.ps1 -Restart`. No administrator rights are required for normal use.

### Disk images and OCR: Linux containers

Install Docker Engine with Compose, or Docker Desktop with Linux containers.
From the repository root:

```sh
docker compose up --build -d
docker compose logs --tail=50 init api evidence ai
docker compose exec api cat /data/access.json
```

The last command shows your locally generated login. Do not share its output.
Open <http://127.0.0.1:8000/> once the API is healthy. This image installs Sleuth
Kit, EWF support, Tesseract English OCR and archive tools. Availability and scan
limits still apply. Stop with `docker compose stop`. Keep the `xeye_data` volume
for your cases and keys. Do not delete that volume as a troubleshooting step.

Use either the Windows launcher or Compose on port 8000 at a time. The native
and container installations have separate accounts and case stores.

## What is included

| Folder | Purpose |
| --- | --- |
| `xeye/` | Case API, parsers, evidence storage, reports and browser interface |
| `xeye_ai/` | Local inference, training and evaluation code |
| `xeye_graph/` | Internal correlation worker retained for compatibility |
| `xeye_research/` | Public-source index and controlled collection |
| `models/` | Six registered components, ONNX weights and tokenizers |
| `model-cards/`, `EVALUATION.md` | Measured scores and known limitations |
| `TRAINING_SOURCES.json`, `notebooks/` | Pinned training sources and walkthroughs |
| `notices/` | Third-party licenses and attribution |
| `tests/` | Tests using synthetic fixtures |

The interface has Overview, Case Library, Evidence Vault, AI Analysis, Public
Research, Data, Models & Training, Reports & Exports, and Settings & Access.
The custody ledger remains part of evidence handling and report generation.

## First investigation

1. Sign in and create a case in Case Library.
2. Open Evidence Vault, choose a file you are authorized to examine and ingest it.
3. Wait for the worker to finish. Review warnings, hashes and extracted records.
4. Open AI Analysis. Analyze and summarize are separate actions. Review the
   source locations attached to excerpts and any selection limits.
5. Use Reports & Exports to generate your own case report.

An uploaded file becomes a stored copy. Independently record the source hash
when forensic procedure requires it, and verify it against the stored copy.
Do not treat an AI highlight as proof without checking its source and context.

## Scope and limitations

Disk-image parsing supports the installed tools and readable file systems.
A `.dd` image is not the same as an Autopsy `.aut` project or case database.
This release supports Windows user-mode `.dmp`/`.mdmp` process minidumps, not
arbitrary whole-system RAM or kernel dumps. Encrypted, damaged or unsupported
content can remain unreadable. OCR depends on language data and image quality.

The six components perform entity recognition, ATT&CK mapping, evidence triage,
log anomaly scoring, extractive summary and evidence Q&A. Scores measure
different tasks and datasets. See `EVALUATION.md` instead of treating them as
one overall accuracy. Some tests use small or simulated datasets.

Runtime training inputs are not needed for inference. They are deliberately
not bundled. See `PHASE3.md` and `TRAINING_SOURCES.json` to obtain the pinned
public sources under their respective terms if you want to retrain models.
Local analysis does not automatically retrain from uploaded cases.

## Test and privacy checks

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m xeye_ai verify-models
.\.venv\Scripts\python.exe -m pytest -q
```

Optional Linux tools and integration settings may cause explicit skips.
`python deploy/release_check.py .` checks the publication boundary. CI repeats
source checks and synthetic tests. It cannot prove that every future file is
free of confidential content. Review changes before every push.

This repository intentionally excludes real evidence, case databases, accounts,
private keys, personal reports, presentation decks, demo videos and local Git
history. See `PUBLICATION_REVIEW.md` for the checked scope and `SECURITY.md` for
runtime privacy guidance. Keep the service on loopback unless you configure and
review a separate secure deployment.

## License notices

Third-party models, catalogs, data-derived artifacts and frontend libraries
retain their original license terms in `notices/` and `xeye/static/vendor/`.
Model availability does not grant unrestricted rights to underlying datasets.
This snapshot does not add a new license for the original project code.
