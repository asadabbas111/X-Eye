"""Check publication filenames and common secret formats without printing values."""
from __future__ import annotations

import argparse
import re
import subprocess
from pathlib import Path


FORBIDDEN_DIRS = {
    '.venv', '.xeye-local', '.xeye-smoke', 'xeye-data', 'xeye-public',
    'training-inputs', 'vault', 'backups', 'deliverables', 'reports', '__pycache__',
}
FORBIDDEN_SUFFIXES = {
    '.dd', '.raw', '.e01', '.dmp', '.mdmp', '.mem', '.vmem', '.db', '.sqlite',
    '.sqlite3', '.pdf', '.docx', '.pptx', '.mp4', '.webm', '.zip', '.log', '.pyc',
}
SECRETS = {
    'private-key': re.compile(rb'-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----'),
    'github-token': re.compile(rb'\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b'),
    'aws-access-id': re.compile(rb'\b(?:AKIA|ASIA)[A-Z0-9]{16}\b'),
    'slack-token': re.compile(rb'\bxox[baprs]-[A-Za-z0-9-]{20,}\b'),
    'credential-in-url': re.compile(rb'https?://[^\s/:]+:[^\s/@]+@[A-Za-z0-9.-]+'),
}


def review(root: Path) -> tuple[int, list[str]]:
    root = root.resolve()
    # Use only this repository's index. Never inherit a parent/home repository.
    if (root / '.git').exists():
        output = subprocess.run(['git', '-C', str(root), 'ls-files', '-z'],
                                capture_output=True, check=True).stdout
        paths = [root / name.decode('utf-8') for name in output.split(b'\0') if name]
    else:
        paths = [p for p in root.rglob('*') if p.is_file() and '.git' not in p.parts]
    findings = []
    for path in paths:
        relative = path.relative_to(root)
        parts = {part.lower() for part in relative.parts}
        if parts & FORBIDDEN_DIRS or path.suffix.lower() in FORBIDDEN_SUFFIXES:
            findings.append(f'forbidden-file: {relative.as_posix()}')
        if path.name.lower() in {'.env', 'access.json', 'vault-key', 'vault_key'}:
            findings.append(f'private-runtime-file: {relative.as_posix()}')
        if path.is_symlink():
            findings.append(f'symlink-needs-review: {relative.as_posix()}')
            continue
        data = path.read_bytes()
        for label, pattern in SECRETS.items():
            if pattern.search(data):
                findings.append(f'{label}: {relative.as_posix()} (value omitted)')
    return len(paths), findings


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path, nargs='?', default=Path('.'))
    args = parser.parse_args()
    count, findings = review(args.root)
    for item in findings:
        print(item)
    print(f'Checked {count} publication files. Findings: {len(findings)}.')
    raise SystemExit(1 if findings else 0)


if __name__ == '__main__':
    main()
