# Publication boundary and validation

This is a clean source snapshot, prepared in an independent Git repository.
It does not inherit an existing workstation's Git history or commit identity.

## Included

Application source, browser assets, six registered local AI components, model
weights and integrity hashes, training code, source provenance, dependency
lists, setup scripts, container configuration, synthetic tests and license
notices. Training notebooks have no saved output or execution state.

## Excluded

Personal names and roll numbers associated with the project authors, personal
reports, presentation decks, videos, real case images, extracted private case
content, case databases, vaults, local accounts, passwords, encryption keys,
sessions, environment files, backups, virtual environments and package caches.
Public third-party attribution remains as required by its licenses.

## Review performed

- Allowlisted source copy with a fresh repository boundary.
- Identifier review across the publication payload, including model binaries.
- Notebook output review and application-logo metadata review.
- A tracked-file publication check for forbidden runtime and document types.
- Gitleaks 8.30.1 with its default secret rules and complete value redaction.
  Three generic-key matches were verified as tokenizer SHA-256 integrity
  digests. The included configuration permits only those checksum-shaped lines
  in the model registry. It does not exclude the whole registry from scanning.
- Fresh Python 3.12 virtual environment installed from the public dependency
  lists. `pip check` found no broken requirements and all six model payloads
  passed their integrity checks.
- Native launcher started the API and workers in a new empty private workspace.
- The full fresh-install Windows regression completed with **62 passed and
  13 conditional skips**. Optional native tools and integration settings govern
  those skips. The installation also passed `pip check`.
- A live synthetic workflow completed upload, background extraction, AI
  analysis, summarization and PDF export with source and custody sections.
  The generated test report and case data are not included here.

Docker is not installed on the preparation workstation. The Compose files and
Linux dependencies are provided with a CI build and startup job, but no local
container build result is claimed. Optional native parsers require their
documented system dependencies. This review is not a guarantee that future
changes cannot introduce private content. Recheck every update before pushing.
