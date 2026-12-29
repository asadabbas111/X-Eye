"""Offline message headers and bodies from EML and Outlook MSG."""

from __future__ import annotations

from email import policy
from email.parser import BytesParser
from html.parser import HTMLParser
from pathlib import Path

from ..models import Artifact, EvidenceError, InputFile
from .base import BaseParser, Context, LimitExceeded


class HtmlText(HTMLParser):
    """Read visible text without visiting embedded links or loading resources."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.hidden = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in {"script", "style"}:
            self.hidden += 1
        if tag in {"p", "br", "div", "li", "tr"}:
            self.parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        if tag in {"script", "style"}:
            self.hidden = max(0, self.hidden - 1)

    def handle_data(self, data: str) -> None:
        if not self.hidden:
            self.parts.append(data)


def _html(value: str) -> str:
    reader = HtmlText()
    reader.feed(value)
    reader.close()
    return "".join(reader.parts)


class EmlParser(BaseParser):
    """Extract decoded headers and inline text MIME parts."""

    method = "eml-v1"
    priority = 80

    def can_parse(self, source: InputFile) -> bool:
        return source.mime == "mail" or (source.mime == "text" and Path(source.name).suffix.lower() == ".eml")

    def parse(self, source: InputFile, context: Context) -> list[Artifact]:
        output: list[Artifact] = []
        with source.path.open("rb") as stream:
            message = BytesParser(policy=policy.default).parse(stream)
        if not list(message.keys()):
            raise EvidenceError("invalid_eml_headers")
        if message.defects:
            context.warn("eml_format_defects")
        raw_dates = [value for name, value in message.raw_items() if name.casefold() == "date"]
        for header in ("From", "To", "Cc", "Bcc", "Subject", "Message-ID", "Date", "Reply-To"):
            for index, value in enumerate(message.get_all(header, []), 1):
                raw = raw_dates[index - 1] if header == "Date" else str(value)
                context.observe(output, raw, source.location(header=header, occurrence=index), self.method,
                                kind="mail_header", timestamp=raw if header == "Date" else None,
                                pii=header != "Date")
        for number, part in enumerate(message.walk(), 1):
            if number > context.settings.max_members:
                raise LimitExceeded("eml_part_limit")
            if part.is_multipart():
                continue
            if part.get_content_disposition() == "attachment":
                context.warn("eml_attachment_not_expanded")
                continue
            kind = part.get_content_type()
            if kind not in {"text/plain", "text/html"}:
                continue
            try:
                body = part.get_content()
            except (LookupError, UnicodeError, ValueError) as error:
                raise EvidenceError("eml_text_encoding_error") from error
            for index, line in enumerate((_html(body) if kind == "text/html" else body).splitlines(), 1):
                context.observe(output, line, source.location(mime_part=number, line=index,
                                representation=kind), self.method, kind="mail_body", pii=True)
        return output


class MsgParser(BaseParser):
    """Read Outlook compound messages with the local extract-msg library."""

    method = "outlook-msg-v1"
    priority = 80

    def can_parse(self, source: InputFile) -> bool:
        return source.mime == "ole" and Path(source.name).suffix.lower() == ".msg"

    def parse(self, source: InputFile, context: Context) -> list[Artifact]:
        import extract_msg

        output: list[Artifact] = []
        try:
            with extract_msg.openMsg(str(source.path), delayAttachments=True) as message:
                for name in ("sender", "to", "cc", "bcc", "subject", "messageId", "date"):
                    value = getattr(message, name, None)
                    if value is not None:
                        raw = str(value)
                        context.observe(output, raw, source.location(mapi_property=name), self.method,
                                        kind="mail_header", timestamp=value if name == "date" else None,
                                        pii=name != "date")
                for line_number, line in enumerate((getattr(message, "body", None) or "").splitlines(), 1):
                    context.observe(output, line, source.location(mapi_property="body", line=line_number),
                                    self.method, kind="mail_body", pii=True)
                context.warn("msg_attachments_not_expanded")
        except (LimitExceeded, MemoryError):
            raise
        except Exception as error:
            raise EvidenceError("unsupported_or_corrupt_msg") from error
        return output
