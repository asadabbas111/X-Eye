"""Built-in parser discovery and format dispatch."""

from __future__ import annotations

from importlib import import_module
from pathlib import Path
from pkgutil import iter_modules

from ..models import Artifact, EvidenceError, InputFile, Location, RetryableError
from ..signatures import detect
from .base import BaseParser, Context

for module in iter_modules(__path__):
    if module.name != "base" and not module.name.startswith("_"):
        import_module(f"{__name__}.{module.name}")


def extract_file(
    path: Path, name: str, context: Context, members: tuple[Location, ...] = (),
) -> tuple[list[Artifact], str]:
    """Select one parser by signature and bounded format-specific detection."""
    if not members:
        context.root_name = name
    family, warning = detect(path, name)
    if warning:
        context.warn(warning)
    source = InputFile(path, name, family, members)
    from ..deep_scan import DeepScanner

    output: list[Artifact] = []
    if members:
        if context.scanner is None:
            context.scanner = DeepScanner(context)
        context.scanner.scan(source, context, output, warning)
    for parser in sorted(BaseParser.registry, key=lambda item: item.priority, reverse=True):
        if parser.can_parse(source):
            try:
                output.extend(parser.parse(source, context))
            except (EvidenceError, RetryableError) as error:
                if not members:
                    raise
                prefix = "archive_member_skipped:" if members[-1].get("archive_member", True) else "disk_file_parse_skipped:"
                context.warn(prefix + str(error))
                if str(error).endswith("_limit"):
                    context.warn("limit_at:" + " -> ".join([context.root_name, *(entry["path"] for entry in members)]))
            return output, parser.method
    if members:
        return output, "deep-scan-v1"
    raise EvidenceError("unsupported_evidence_format")
