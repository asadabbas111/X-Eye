# Disk images and recursive archive analysis

Install the optional forensic libraries with `python -m pip install -r requirements-phase2b.txt`. Put Sleuth Kit's `blkls` and a RAR backend such as `unar` or `unrar` on the worker's PATH. Install the native libarchive library for the CPIO, AR, and CAB fallback. The Docker build includes these dependencies.

Upload a raw `.dd`, `.img`, or `.raw` image, or the first segment of an `.E01` or `.Ex01` image. Use a single batch for a split image. Include all segments with their original common stem and numeric suffixes, such as `disk.001`, `disk.002` or `disk.E01`, `disk.E02`. X-Eye verifies each segment's original before reading the set. A gap or rejected segment blocks analysis of the set. Raw streams ending early can only be identified when a later segment or expected length is available.

## Analyze an existing Autopsy case

1. Close the case in Autopsy and make a copy of its `.aut` metadata file and its single-user SQLite case database, typically `autopsy.db`. Use a complete, checkpointed database snapshot. Recent transactions in a separate SQLite WAL must be included in the snapshot before upload.
2. Open or create an X-Eye case. Under **Evidence files**, select the copies and click **Ingest files**. You can also attach Autopsy CSV exports or files extracted from the image.
3. Open **Artifacts** for case metadata, file paths, stored hashes and supported Autopsy analysis attributes. **Timeline** shows recognized file and attribute times. The stored file hashes describe values recorded by Autopsy. X-Eye hashes the uploaded database and manifest separately for custody.
4. Upload the raw image separately for X-Eye to inspect file contents, recover deleted data, or carve unallocated space. Raw image analysis requires the native disk dependencies on its worker. The Linux deployment supplies the disk-analysis dependencies for hosts where the Windows libraries are unavailable.

The worker verifies each upload and reads a disposable copy. It opens SQLite snapshots read-only and treats paths recorded in the case as metadata. Multi-user PostgreSQL case servers and live disks require a locally exported evidence snapshot or an independently acquired image.

The worker records MBR/GPT partition ranges or a whole-image filesystem. Filesystem support comes from the installed Sleuth Kit build. Each extracted file gets an inventory finding tied to the original evidence receipt, with three hashes, filesystem path, partition, inode, timestamps, and available physical extents. Extracted file bytes live in temporary parser scratch during analysis. Resident streams are identified by inode and stream name. Image progress includes MiB read, including repeated reads of the same parts of the image.

Deleted metadata and file contents can survive independently. Recovered bytes are labeled by recovery method. The carver uses contiguous signature matches in unallocated partition space and in filesystem blocks listed by `blkls`. It looks for JPEG, PNG, PDF and ZIP boundaries and recognizes DOCX structure within ZIP. Fragmented files, missing boundaries, reused storage, and damaged media can yield incomplete recovery. Signature candidates and image reads are bounded, and unreadable regions are reported as warnings.

ZIP, 7z, RAR, TAR, GZIP, BZIP2, and XZ contents go through the same inventory, triage, and text extraction as disk files. Nested findings include the archive chain. Encrypted archives have a case finding with a **Retry with password** form. A retry processes the original evidence using the supplied password in memory. The password applies to encrypted layers for that run, and the resulting findings are scoped to the evidence receipt.

Default YARA rules cover CTF flag shapes, credentials, and a malware-test marker. Set `XEYE_YARA_RULES` to add a local rules file. Local-rule strings and default credential matches are redacted in YARA findings. High entropy and image-size findings indicate material for manual review. Extracted text produces indicators immediately and queues local Phase 3 analysis. The graph uses the eligible observations and completed local model claims.

Build a local known-file database from a [NIST NSRL RDS distribution](https://www.nist.gov/itl/csd/secure-systems-and-applications/national-software-reference-library-nsrl/nsrl-download-0), a legacy NSRL CSV, or a text list of known-bad digests. The list accepts one MD5, SHA-1, or SHA-256 per line. Set `XEYE_KNOWN_HASHES` to the resulting database path. Known-good findings remain searchable and are skipped by automatic text review. Known-bad matches take priority when both sets match.

```sh
python -m xeye.hash_sets known.sqlite3 --nsrl RDS.db --bad known-bad.txt
```

| Setting | Default |
| --- | --- |
| `XEYE_MAX_DEPTH` | 10 archive levels |
| `XEYE_MAX_ARCHIVE_BYTES` | 2 GiB expanded per evidence job |
| `XEYE_MAX_MEMBERS` | 400 archive members per evidence job and 400 carve candidates per partition |
| `XEYE_MAX_DISK_FILE_BYTES` | 2 GiB per extracted file |
| `XEYE_MAX_UPLOAD` | 64 MiB per uploaded original |
| `XEYE_MAX_REQUEST_BYTES` | 128 MiB per upload request, subject to upload and file-count limits |
| `XEYE_PARSE_TIMEOUT` | 180 seconds per parse |

For multi-GB images, raise the upload and request limits and configure a longer parser timeout. Increase the upstream proxy body limit and timeouts if one is in use. The vault and worker keep verified working copies on disk, including temporary authenticated plaintext for encrypted originals. Size the scratch and vault volumes for the submitted image and its concurrent working copies.

The Windows launcher can dispatch disk-image jobs to WSL using `work/xeye-local/wsl-parser.json`. Set `distribution`, `python`, and `project` to the installed distribution, Linux Python executable with the Phase 2B dependencies, and a Linux-native parser code directory. The optional `tools` entry points to a Linux toolkit directory containing `usr/bin/blkls` and its `usr/lib/x86_64-linux-gnu` libraries. The launcher synchronizes the parser code at startup. `maxUpload`, `maxRequestBytes`, and `parseTimeout` override the local limits.

Install Tesseract or the `tesserocr` binding in the Linux worker environment. The Windows launcher uses the language files in `work/phase2-tessdata`. The worker stages the languages selected by `XEYE_OCR_LANGUAGE` inside each restricted parser job. OCR runs locally.

Disk files have their own record and artifact limits within the image-wide budget. `XEYE_MAX_DISK_FILE_RECORDS` and `XEYE_MAX_DISK_FILE_ARTIFACTS` control those limits. When a line-oriented file reaches a limit, the worker keeps the text already indexed and continues with later files while the image-wide budget allows. The disk parser reserves time to save findings before the worker timeout. Reports display disk scan warnings so searches can be interpreted in light of scan coverage.

WSL stages the verified working copy in private, disk-backed Linux scratch under `/var/tmp`. Single raw images stream from the Windows worker to WSL, which verifies the image hash before parsing. Zero-filled blocks are stored sparsely, preserving the logical image size and bytes. The Windows worker keeps the case, original vault receipt, and custody record. Findings appear in the same localhost case.

To run an independent local workspace, pass its parent directory with `-LocalHome` and a free loopback port with `-Port`. Put its WSL settings alongside its vault key. `-EmptyWorkspace` initializes an account and public index without seeding demo cases.

The Windows launcher reads an optional `vault-write-dir` file beside the vault key. Its sole line is an absolute path to a writable directory for encrypted originals and staging. X-Eye still looks for previously stored originals in the legacy vault using the same key and custody database. Historical originals require read access to their legacy storage.

`python -m pytest -q tests/test_phase2b.py` exercises synthetic nested and encrypted archives, hash lists, bounds, and ext2 images built with `dd`, `mkfs.ext2`, and `debugfs`. Disk recovery checks require `pytsk3` and `blkls`. The EWF variants also use `ewfacquirestream`. Set `XEYE_TEST_LARGE_IMAGE=1` to include a sparse 3 GiB streaming test on Linux.
