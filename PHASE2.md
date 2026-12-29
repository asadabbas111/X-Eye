# X-Eye Phase 2

An offline evidence workbench for original-byte preservation, deterministic extraction, local OCR, and UTC timelines. Open the Evidence view to inspect hashes and processing status, Artifacts for source-located observations, and Timeline for ordered timestamps.

## Plan and trade-offs

- FastAPI, SQLite WAL, the X-Eye logo and a local browser keep the workstation self-contained. One persistent worker claims jobs from SQLite. A fresh subprocess for each extraction contains parser failures and adds startup latency.
- Accepted bytes live in the read-only vault by SHA-256. MD5 serves interoperability. Each upload has its own custody receipt even when physical bytes deduplicate. A visible duplicate flag applies within the case.
- A working copy is independently verified against both digests before each run, including cache hits. Cache keys combine the SHA-256, filename and processor fingerprint. Findings carry their own receipt and version even when parsed results are reused.
- Deterministic artifacts describe recorded content. OCR transcriptions are identified separately with recognition scores. Confidence expresses the extraction method’s output. The investigator decides what the evidence establishes.

## Structure

    xeye/
      api.py, auth.py, views.py     Local API, role checks and paginated views
      config.py, store.py           Environment settings, SQLite and custody ledger
      vault.py, worker.py           Originals, verification and processing jobs
      parse_process.py              Disposable extraction process
      parsers/                      Parser contract and auto-registered format plugins
      signatures.py, indicators.py  File signatures and validated indicators
      models.py, times.py           Artifact types and UTC normalization
      migrations/                   Numbered SQLite migrations
      checkpoint.py, legacy.py      Signed checkpoints and Phase 1 import
      samples.py, benchmark.py       Synthetic evidence and benchmark
      static/                       Dashboard, evidence, artifacts and timeline
    tests/                          Unit and integration tests
    requirements.txt                Runtime dependencies
    requirements-dev.txt            Test and benchmark dependencies

## Setup

Use Python 3.12. On a connected computer matching the offline laptop’s OS, Python version and CPU architecture, stage the wheels.

    python -m pip wheel --wheel-dir wheelhouse -r requirements-dev.txt

Copy this project, the wheelhouse and any native prerequisites to the offline machine. Create a virtual environment with `python -m venv .venv`. Activate it using `.\.venv\Scripts\Activate.ps1` on Windows or `source .venv/bin/activate` on Linux/macOS, then install from the local wheelhouse.

    python -m pip install --no-index --find-links wheelhouse -r requirements-dev.txt

- **Windows x64:** The requirements include a libmagic binding and a local Tesseract library wheel. Place `eng.traineddata` in a local directory and set `$env:XEYE_TESSDATA = 'C:\path\to\tessdata'`. If a native `tesseract.exe` is discoverable, the app uses it. Otherwise the library reads the configured language directory. [Official English traineddata](https://github.com/tesseract-ocr/tessdata_fast/blob/4.1.0/eng.traineddata)
- **Linux/macOS:** Provision native libmagic and Tesseract 5 plus language data before disconnecting. On Debian-based systems, stage `libmagic1` or the equivalent package, `tesseract-ocr` and `tesseract-ocr-eng`. On macOS, the corresponding Homebrew formulas include `libmagic` and `tesseract`. Set `XEYE_TESSERACT` for a nonstandard executable path. [Tesseract installation](https://tesseract-ocr.github.io/tessdoc/Installation.html), [python-magic installation](https://github.com/ahupp/python-magic#installation)
- **Workspace:** Set `XEYE_DATA_DIR` to a permission-restricted local volume. The default is `./xeye-data`. Use identical settings in both terminals. Set `XEYE_DEFAULT_TIMEZONE` only when an IANA timezone applies to the evidence. Times lacking sufficient context stay in Artifacts as unresolved observations.
- **OCR:** `XEYE_OCR_LANGUAGE` defaults to `eng`. Set `XEYE_TESSDATA` explicitly to include language-file digests in the processor fingerprint. Restart the worker after updating tool binaries, language files or settings.

In the project directory, provision an account and launch the loopback API.

    python -m xeye add-user custodian --admin
    python -m uvicorn xeye.api:app --host 127.0.0.1 --port 8000

In a second terminal in the same directory, launch the worker.

    python -m xeye worker

Open [the local workbench](http://127.0.0.1:8000), sign in, create a case, select multiple files and choose **Ingest files**. Use `python -m xeye add-user NAME` to provision additional users. Grant case membership through the local API. Reviewers see flagged PII values masked. Investigators can submit files, rerun analysis and download verified originals. Custodians can also grant membership, inspect custody and archive a case. Workspace administrators can access every case.

## Formats and locators

| Input | Extraction and provenance |
|---|---|
| PDF | PDFium text by page and line. Pages without usable text go through Tesseract. |
| DOCX | Body paragraphs and table cells with document part, block, row and column. |
| TXT, LOG, Markdown | UTF-8 or BOM-marked UTF-16 lines. Replacement characters generate a warning. |
| CSV, TSV, JSON | Physical CSV start line, logical row, column and header. JSON uses JSON Pointer and rejects duplicate keys. |
| EML and Outlook MSG | Decoded headers and inline body with MIME part, header occurrence, or MAPI property and line. Submit attachments separately if needed. |
| Images | PNG, JPEG, TIFF, GIF, BMP, WebP. EXIF and first-frame OCR with tag, frame or OCR line. |
| Syslog and Apache/Nginx | Traditional and RFC 5424 syslog and common/combined access logs. Syslog dates without a year stay unresolved. |
| Windows EVTX | Event record number and byte offset, source-located fields, and paginated JSON/CSV event exports. |
| Chrome and Firefox | Exported, checkpointed history SQLite with visit row ID, table and field. Acquire a standalone snapshot before uploading a live WAL database. |
| Chats | WhatsApp text layouts, Telegram-style ISO-bracketed transcripts, and structured JSON. Ambiguous locale dates stay unresolved. |
| Autopsy and Sleuth Kit CSV | Listing fields, file times and hash observations located by row and cell. |
| ZIP and TAR | Recursive ZIP, TAR and gzip TAR. Logical member path and dual member hashes accompany every child finding. Scratch filenames are generated by X-Eye. |

Rules cover IPv4/IPv6, domains, URLs, email, international-format phones, MAC addresses, labeled usernames, MD5/SHA-1/SHA-256 strings, checksum-valid BTC and EIP-55 ETH addresses, CVE IDs, registry keys and file paths. Refanging preserves the corresponding spans in the observed text. A hash-shaped string in evidence and the verified digest of the original are distinct observations.

Artifacts carry case, receipt, run, source SHA-256 and MD5, original and normalized value, locator, extraction method, processor fingerprint, confidence, original timezone, UTC time, PII flag and creation time. Character spans are zero-based and end-exclusive within the named decoded representation. The timeline sorts dated observations by UTC and artifact ID. Dates with insufficient context remain visible through the Artifacts view.

## Migrations and custody

Startup applies the numbered SQL migrations to `phase2.sqlite3`. To import Phase 1, close the old application and use a checkpointed copy of its `data` directory.

    python -m xeye import-phase1 C:\path\to\Phase1\data --as-user custodian

The import keeps legacy case and evidence IDs, verifies the stored SHA-256, computes MD5 at import and queues fresh extraction. Repeating the command skips already-imported receipts. Missing or mismatched originals are reported and logged while other files continue. The new custody baseline begins at import. Earlier reports, AI outputs and heuristic graph edges fall outside this migration.

Use independently controlled media for signed checkpoints. Keep the private signing key separate from the case workspace.

    python -m xeye verify-audit
    python -m xeye checkpoint-keygen C:\audit-media\private.key C:\audit-media\public.key
    python -m xeye checkpoint C:\audit-media\private.key C:\audit-media\checkpoint-001.json
    python -m xeye verify-checkpoint C:\audit-media\public.key C:\audit-media\checkpoint-001.json

## API

Obtain a bearer session from `POST /api/session`. Local route documentation is at `/docs`. The multipart file fields are listed below.

| Operation | Route |
|---|---|
| Create or list cases | `POST /api/cases`, `GET /api/cases` |
| Set a case role | `PUT /api/cases/{case_id}/members` |
| Single upload | `POST /api/cases/{case_id}/evidence` with `file` |
| Batch upload | `POST /api/cases/{case_id}/batches` with repeated `files` |
| Progress | `GET /api/batches/{batch_id}`, `GET /api/jobs/{job_id}` |
| Reverify and rerun | `POST /api/evidence/{evidence_id}/runs` |
| Verified download | `GET /api/evidence/{evidence_id}/download` |
| Read findings | `GET /api/cases/{case_id}/evidence`, `/artifacts`, `/timeline` |
| Review custody | `GET /api/cases/{case_id}/custody` |
| Export events | `GET /api/cases/{case_id}/windows-events.json` or `.csv` |

Artifacts and timeline use seek cursors. An authorized investigator can query historical artifacts by `run_id`. The default views use the newest run per receipt and withhold old results after a failed current run. CSV event exports return the next cursor in `X-Next-Cursor`.

## Tests and benchmark

    python -m pytest -q
    python -m xeye.samples samples
    python -m xeye.benchmark --repeat 3

The sample directory includes clean evidence, a corrupt JSON file, a PDF renamed to TXT and a safe ratio-limit stand-in that expands to only 8 KiB. The corrupt file and ratio stand-in should fail without stopping the batch. The PDF should extract with an extension warning.

Configure local OCR for the scanned PDF and image checks. To include the binary format checks, point `XEYE_TEST_MSG` and `XEYE_TEST_EVTX` to compatible local fixtures. [MSG validation fixture](https://github.com/TeamMsgExtractor/msg-extractor/blob/8ec3af862980c34d1387f546aa2488eb4b044c93/example-msg-files/multi-stream.msg), [EVTX validation fixture](https://github.com/williballenthin/python-evtx/blob/v0.8.1/tests/data/issue_38.evtx)

The benchmark uses one worker, a fresh workspace per repeat, and an in-process API client. The timed interval starts with the multipart POST and ends when all jobs reach a terminal status. It reports both terminal and successful files per minute. [Measured acceptance results](PHASE2-ACCEPTANCE.md)

## Complexity and limits

- Ingest and working-copy verification each use `Θ(B)` time for `B` bytes and a 1 MiB streaming buffer. Deduplication still verifies the candidate bytes.
- Archives use `O(B + U + M)` stream and metadata work for compressed bytes `B`, expanded bytes `U` and member count `M`. The defaults are depth 3, 400 members, 96 MiB of shared expansion, and a 200:1 ZIP/gzip ratio cap.
- Indicator rules make a fixed number of scans over bounded text segments. Windows/Unix path matches are checked against URL spans in `O(P log V)` for `P` path candidates and `V` URL spans. Validation and SQLite index updates add per-finding work. OCR cost varies with raster size and content.
- Timeline retrieval seeks into an ordered index. With `A` dated rows, `S` candidate rows scanned and `J` indexed runs, `O(log A + S log J)` is a conservative query bound including latest-run checks.
- The upload defaults to 64 MiB per file and 32 files per batch, with a request ceiling near 128 MiB. A run defaults to 350 PDF pages, 20 million pixels per raster, 12,000 records and 20,000 artifacts. Parser wall time defaults to 180 seconds. Native CLI OCR also has a per-image timeout of 30 seconds. Settings are in `xeye/config.py`.
- Permanent format and integrity errors fail just that job. Transient failures and lost worker leases retry with bounded backoff. `python -m xeye worker --drain` processes currently due jobs. Use the persistent worker to process later retries.

## Risks and next step

Original read-only protection relies on host permissions and storage behavior. A host administrator can change storage, so retain verified backups and signed checkpoints on independently controlled media. Publication precedes the SQLite commit. An interruption can leave an orphan blob, which a matching later ingest verifies and reuses. A worker crash can also leave temporary files for the operator to examine. [NIST evidence preservation guidance](https://doi.org/10.6028/NIST.IR.8387)

The parser process has time and format budgets. It shares the worker’s host permissions. For hostile files, use a restricted worker account and enforce outbound blocking at the OS boundary as well. OCR can misread characters, and PII flags are heuristic. Verify high-impact findings against the source representation.

The next proposed phase is the public-source snapshot corpus and offline research search.

