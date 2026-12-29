"""Environment configuration shared by all local processes."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from zoneinfo import ZoneInfo


@dataclass(frozen=True)
class Settings:
    """Resource and processing limits for a single-machine installation."""

    root: Path
    max_upload: int = 64 * 1024 * 1024
    max_files: int = 32
    max_archive_bytes: int = 2 * 1024**3
    max_members: int = 400
    max_depth: int = 10
    max_ratio: int = 200
    max_records: int = 12_000
    max_artifacts: int = 20_000
    max_pages: int = 350
    max_image_pixels: int = 20_000_000
    parse_timeout: int = 180
    ocr_timeout: int = 30
    max_attempts: int = 3
    retry_base: float = 2
    timezone: str = ""
    tesseract: str = "tesseract"
    ocr_language: str = "eng"
    tessdata: str = ""
    yara_rules: str = ""
    known_hashes: str = ""
    max_disk_file_bytes: int = 2 * 1024**3
    max_disk_file_records: int = 1_000
    max_disk_file_artifacts: int = 2_500
    max_request_bytes: int = 128 * 1024**2
    vault_write_dir: str = ""

    @classmethod
    def from_env(cls) -> Settings:
        """Load runtime settings and validate an optional IANA source timezone."""
        defaults = cls(Path("xeye-data"))
        timezone = os.getenv("XEYE_DEFAULT_TIMEZONE", "")
        if timezone:
            ZoneInfo(timezone)
        limits = {
            name: int(os.getenv("XEYE_" + name.upper(), str(getattr(defaults, name))))
            for name in (
                "max_upload", "max_files", "max_archive_bytes", "max_members",
                "max_depth", "max_ratio", "max_records", "max_artifacts", "max_pages",
                "max_image_pixels", "parse_timeout", "ocr_timeout", "max_attempts", "max_disk_file_bytes",
                "max_request_bytes", "max_disk_file_records", "max_disk_file_artifacts",
            )
        }
        if min(limits.values()) < 1 or limits["ocr_timeout"] >= limits["parse_timeout"]:
            raise ValueError("Evidence limits must be positive and OCR timeout below parser timeout.")
        return cls(
            root=Path(os.getenv("XEYE_DATA_DIR", "xeye-data")).resolve(),
            timezone=timezone,
            tesseract=os.getenv("XEYE_TESSERACT", "tesseract"),
            ocr_language=os.getenv("XEYE_OCR_LANGUAGE", "eng"),
            tessdata=os.getenv("XEYE_TESSDATA", ""),
            yara_rules=os.getenv("XEYE_YARA_RULES", ""),
            known_hashes=os.getenv("XEYE_KNOWN_HASHES", ""),
            vault_write_dir=os.getenv("XEYE_VAULT_WRITE_DIR", ""),
            **limits,
        )

    @property
    def vault(self) -> Path:
        """Directory holding staged and published originals on one volume."""
        return Path(self.vault_write_dir).resolve() if self.vault_write_dir else self.root / "vault"
