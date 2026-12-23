"""Safe, bounded parsing of declared document formats.

* Only declared formats are accepted, and the bytes must *match* the declaration
  (a PDF must start with ``%PDF-``; text must be strict UTF-8 without NUL bytes).
* Hard limits on bytes, pages and characters; encrypted PDFs are refused.
* Nothing is executed: no macros, no JavaScript, no external references are followed.
  pypdf only extracts text.
* OCR is an optional engine behind ``OcrEngine``. When none is configured, pages without a
  text layer are reported as a limitation instead of being silently dropped.
"""

from __future__ import annotations

import io
import logging
from dataclasses import dataclass, field
from typing import Protocol

from secassess.contracts.knowledge import DeclaredFormat

MAX_BYTES = 20_000_000
MAX_PAGES = 1000
MAX_CHARS = 4_000_000

logging.getLogger("pypdf").setLevel(logging.ERROR)  # do not echo document content to logs


class ParseError(ValueError):
    pass


class OcrEngine(Protocol):
    name: str

    def ocr_pdf_page(self, data: bytes, page_index: int) -> str: ...


@dataclass
class ParsedPage:
    number: int | None  # 1-based page for PDFs; None for text formats
    text: str


@dataclass
class ParsedDocument:
    pages: list[ParsedPage]
    page_count: int | None
    limitations: list[str] = field(default_factory=list)

    @property
    def text(self) -> str:
        return "\n".join(p.text for p in self.pages)


def _text(data: bytes) -> ParsedDocument:
    if b"\x00" in data:
        raise ParseError("text documents must not contain NUL bytes")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise ParseError("text documents must be UTF-8") from None
    if text.startswith("%PDF-"):
        raise ParseError("declared as text but the bytes are a PDF")
    if len(text) > MAX_CHARS:
        raise ParseError(f"document exceeds {MAX_CHARS} characters")
    return ParsedDocument([ParsedPage(None, text.replace("\r\n", "\n"))], None)


def _pdf(data: bytes, ocr: OcrEngine | None) -> ParsedDocument:
    if not data.startswith(b"%PDF-"):
        raise ParseError("declared as PDF but the bytes are not a PDF")
    try:
        from pypdf import PdfReader
        from pypdf.errors import PyPdfError

        reader = PdfReader(io.BytesIO(data), strict=False)
        if reader.is_encrypted:
            raise ParseError("encrypted PDFs are not accepted")
        total = len(reader.pages)
    except ParseError:
        raise
    except Exception:
        raise ParseError("PDF could not be parsed") from None
    if total > MAX_PAGES:
        raise ParseError(f"PDF exceeds {MAX_PAGES} pages")
    pages: list[ParsedPage] = []
    limitations: list[str] = []
    chars = 0
    for i in range(total):
        try:
            text = reader.pages[i].extract_text() or ""
        except (PyPdfError, ValueError, KeyError, TypeError):
            text = ""
            limitations.append(f"page {i + 1}: text extraction failed")
        if not text.strip():
            if ocr is not None:
                try:
                    text = ocr.ocr_pdf_page(data, i)
                    limitations.append(f"page {i + 1}: text from OCR ({ocr.name}); may be inexact")
                except Exception:
                    limitations.append(f"page {i + 1}: OCR failed")
            else:
                limitations.append(f"page {i + 1}: no text layer and no OCR engine configured")
        chars += len(text)
        if chars > MAX_CHARS:
            raise ParseError(f"document exceeds {MAX_CHARS} characters")
        pages.append(ParsedPage(i + 1, text))
    return ParsedDocument(pages, total, limitations)


def parse_document(
    data: bytes, declared: DeclaredFormat, ocr: OcrEngine | None = None
) -> ParsedDocument:
    if not data:
        raise ParseError("empty document")
    if len(data) > MAX_BYTES:
        raise ParseError(f"document exceeds {MAX_BYTES} bytes")
    if declared is DeclaredFormat.PDF:
        return _pdf(data, ocr)
    return _text(data)
