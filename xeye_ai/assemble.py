"""Merge independent trainer outputs into a restartable local model bundle."""

from __future__ import annotations

import argparse
import shutil
from pathlib import Path

from .common import file_hash, json_read, json_write


def assemble(destination: Path, components: list[Path]) -> None:
    """Verify trainer files and reject mismatched shared payloads."""
    models = {}
    payloads = {}
    for component in components:
        for name, entry in json_read(component / "registry.json")["models"].items():
            if name in models and models[name]["version"] != entry["version"]:
                raise ValueError(f"Conflicting model version {name}")
            models[name] = entry
            for relative, expected in entry["files"].items():
                source = (component / relative).resolve()
                if not source.is_relative_to(component.resolve()) or file_hash(source) != expected:
                    raise ValueError(f"Damaged trainer payload {name}")
                if relative in payloads and payloads[relative][1] != expected:
                    raise ValueError(f"Conflicting shared payload {relative}")
                payloads[relative] = source, expected
    for relative, (file, expected) in payloads.items():
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        if file != target.resolve():
            candidate = target.with_suffix(target.suffix + ".partial")
            shutil.copyfile(file, candidate)
            if file_hash(candidate) != expected:
                raise ValueError(f"Model copy verification failed: {relative}")
            candidate.replace(target)
    json_write(destination / "registry.json", {"schema": 1, "models": models})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    parser.add_argument("components", type=Path, nargs="+")
    args = parser.parse_args()
    assemble(args.destination, args.components)
