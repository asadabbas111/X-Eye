"""Document, image and local OCR parsers."""

from __future__ import annotations

import csv
import io
import shutil
import subprocess
import zipfile
from collections import defaultdict
from pathlib import Path

from PIL import ExifTags, Image

from ..models import Artifact, EvidenceError, InputFile, Location, RetryableError
from .archives import check_zip_entries, guard_zip
from .base import BaseParser, Context, LimitExceeded


def ocr_image(image: Image.Image, context: Context) -> list[tuple[int, str, float]]:
    """Run Tesseract on an in-memory PNG and retain line-level word scores."""
    if image.width * image.height > context.settings.max_image_pixels:
        raise LimitExceeded("image_pixel_limit")
    executable = shutil.which(context.settings.tesseract)
    tsv = _cli_ocr(image, context, executable) if executable else _binding_ocr(image, context)
    fields = ("level", "page_num", "block_num", "par_num", "line_num", "word_num",
              "left", "top", "width", "height", "conf", "text")
    rows = csv.DictReader(io.StringIO(tsv), fieldnames=fields, delimiter="\t")
    groups: dict[tuple[str, ...], list[tuple[str, float]]] = defaultdict(list)
    for row in rows:
        if row.get("level") != "5" or not (word := (row.get("text") or "").strip()):
            continue
        try:
            score = float(row["conf"])
        except (TypeError, ValueError, KeyError):
            continue
        if 0 <= score <= 100:
            key = tuple(row[field] for field in ("page_num", "block_num", "par_num", "line_num"))
            groups[key].append((word, score / 100))
    return [
        (index, " ".join(word for word, _ in words), round(sum(score for _, score in words) / len(words), 4))
        for index, words in enumerate(groups.values(), 1)
    ]


def _binding_ocr(image: Image.Image, context: Context) -> str:
    """Use the Tesseract library wheel when an executable is unavailable."""
    if not context.settings.tessdata:
        raise RetryableError("tesseract_unavailable_configure_tessdata")
    try:
        from tesserocr import PyTessBaseAPI
    except ImportError as error:
        raise RetryableError("tesseract_unavailable") from error
    try:
        with PyTessBaseAPI(path=context.settings.tessdata, lang=context.settings.ocr_language) as engine:
            engine.SetImage(image.convert("RGB"))
            return engine.GetTSVText(0)
    except (RuntimeError, OSError) as error:
        raise RetryableError("tesseract_failed_check_language_installation") from error


def _cli_ocr(image: Image.Image, context: Context, executable: str) -> str:
    """Use the local Tesseract executable with a per-image timeout."""
    png = io.BytesIO()
    image.convert("RGB").save(png, format="PNG")
    command = [executable, "stdin", "stdout", "-l", context.settings.ocr_language]
    if context.settings.tessdata:
        command.extend(("--tessdata-dir", context.settings.tessdata))
    command.append("tsv")
    try:
        completed = subprocess.run(
            command, input=png.getvalue(), capture_output=True, timeout=context.settings.ocr_timeout, check=False,
        )
    except subprocess.TimeoutExpired as error:
        raise EvidenceError("ocr_timeout") from error
    except OSError as error:
        raise RetryableError("tesseract_could_not_start") from error
    if completed.returncode:
        raise RetryableError("tesseract_failed_check_language_installation")
    return completed.stdout.decode("utf-8", errors="replace")


def _emit_ocr(
    image: Image.Image, context: Context, output: list[Artifact], location: Location, method: str,
) -> None:
    lines = ocr_image(image, context)
    if not lines:
        context.warn("ocr_no_text")
    for index, text, confidence in lines:
        context.observe(output, text, {**location, "line": index, "representation": "ocr"},
                        method + "/tesseract-tsv-v1", kind="ocr_text", confidence=confidence)


class PdfParser(BaseParser):
    """Extract text by page and OCR pages with no usable text layer."""

    method = "pdfium-v1"

    def can_parse(self, source: InputFile) -> bool:
        return source.mime == "pdf"

    def parse(self, source: InputFile, context: Context) -> list[Artifact]:
        import pypdfium2 as pdfium

        output: list[Artifact] = []
        try:
            document = pdfium.PdfDocument(source.path)
        except pdfium.PdfiumError as error:
            raise EvidenceError("corrupt_or_encrypted_pdf") from error
        try:
            if len(document) > context.settings.max_pages:
                raise LimitExceeded("pdf_page_limit")
            for number in range(len(document)):
                page = document[number]
                try:
                    text_page = page.get_textpage()
                    try:
                        text = text_page.get_text_bounded()
                    finally:
                        text_page.close()
                    if any(char.isalnum() for char in text):
                        for index, line in enumerate(text.splitlines(), 1):
                            context.observe(output, line, source.location(page=number + 1, line=index,
                                            representation="pdfium-text"), self.method)
                    else:
                        scale = 2.5
                        width, height = page.get_size()
                        if (width * scale + 1) * (height * scale + 1) > context.settings.max_image_pixels:
                            raise LimitExceeded("pdf_raster_pixel_limit")
                        bitmap = page.render(scale=scale)
                        try:
                            with bitmap.to_pil() as image:
                                _emit_ocr(image, context, output, source.location(page=number + 1), self.method)
                        finally:
                            bitmap.close()
                finally:
                    page.close()
        except pdfium.PdfiumError as error:
            raise EvidenceError("invalid_pdf_page") from error
        finally:
            document.close()
        return output


class DocxParser(BaseParser):
    """Extract paragraph and cell text in document order."""

    method = "docx-v1"
    priority = 75

    def can_parse(self, source: InputFile) -> bool:
        return source.mime == "zip" and Path(source.name).suffix.lower() == ".docx"

    def parse(self, source: InputFile, context: Context) -> list[Artifact]:
        from docx import Document
        from docx.table import Table

        output: list[Artifact] = []
        guard_zip(source.path, context.settings.max_members)
        try:
            with zipfile.ZipFile(source.path) as package:
                check_zip_entries(package, context, office=True)
                if "word/document.xml" not in package.namelist():
                    context.warn("extension_mismatch:.docx:zip")
                    from .archives import ZipParser

                    return ZipParser().parse(source, context)
            doc = Document(source.path)
        except (ValueError, KeyError, zipfile.BadZipFile) as error:
            raise EvidenceError("corrupt_docx") from error
        for index, item in enumerate(doc.iter_inner_content(), 1):
            if isinstance(item, Table):
                for row_number, row in enumerate(item.rows, 1):
                    for column, cell in enumerate(row.cells, 1):
                        context.observe(output, cell.text, source.location(block=index, row=row_number,
                                        column=column, part="word/document.xml"), self.method)
            else:
                context.observe(output, item.text, source.location(block=index, part="word/document.xml"),
                                self.method)
        return output


class ImageParser(BaseParser):
    """Read EXIF tags and perform local OCR on the first image frame."""

    method = "image-exif-v1"

    def can_parse(self, source: InputFile) -> bool:
        return source.mime in {"png", "jpeg", "tiff", "gif", "bmp", "webp"}

    def parse(self, source: InputFile, context: Context) -> list[Artifact]:
        output: list[Artifact] = []
        try:
            with Image.open(source.path) as image:
                if image.width * image.height > context.settings.max_image_pixels:
                    raise LimitExceeded("image_pixel_limit")
                exif = image.getexif()
                tags = {**dict(exif), **exif.get_ifd(ExifTags.IFD.Exif)}
                for tag, value in tags.items():
                    name = ExifTags.TAGS.get(tag, str(tag))
                    if isinstance(value, bytes):
                        value = value[:2048].decode("utf-8", errors="replace")
                    raw = str(value)
                    timestamp = None
                    if name in {"DateTime", "DateTimeOriginal", "DateTimeDigitized"}:
                        offset_tag = {"DateTime": 36880, "DateTimeOriginal": 36881, "DateTimeDigitized": 36882}[name]
                        timestamp = raw + str(tags.get(offset_tag, ""))
                    context.observe(output, raw, source.location(frame=1, exif=name), self.method,
                                    kind="exif", timestamp=timestamp,
                                    pii=name in {"GPSInfo", "BodySerialNumber", "CameraOwnerName"})
                if getattr(image, "n_frames", 1) > 1:
                    context.warn("only_first_image_frame_processed")
                _emit_ocr(image, context, output, source.location(frame=1), self.method)
        except (OSError, Image.DecompressionBombError, SyntaxError) as error:
            raise EvidenceError("corrupt_or_oversized_image") from error
        return output
