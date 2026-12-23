"""Page/line-aware chunking that preserves source references for citations."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

from secassess.contracts.common import sha256_hex

from .parsing import ParsedDocument

MAX_CHUNK_CHARS = 1200
MAX_CHUNKS = 5000
_HEADING = re.compile(r"^\s{0,3}#{1,6}\s+(.+?)\s*#*\s*$")


@dataclass(frozen=True)
class ChunkDraft:
    text: str
    page_start: int | None
    page_end: int | None
    line_start: int | None
    line_end: int | None
    section: str | None


def normalize_text(text: str) -> str:
    """Normalisation used for near-duplicate detection (not for display)."""
    t = unicodedata.normalize("NFKC", text).lower()
    return re.sub(r"\s+", " ", t).strip()


def text_digest(text: str) -> str:
    return sha256_hex(normalize_text(text).encode("utf-8"))


def _emit(out: list[ChunkDraft], buf: list[str], page: int | None, start: int | None,
          end: int, section: str | None) -> None:
    text = "\n".join(buf).strip()
    if text:
        out.append(ChunkDraft(
            text=text, page_start=page, page_end=page,
            line_start=start if page is None else None,
            line_end=end if page is None else None,
            section=section,
        ))


def chunk_document(doc: ParsedDocument) -> list[ChunkDraft]:
    out: list[ChunkDraft] = []
    section: str | None = None
    for page in doc.pages:
        buf: list[str] = []
        start_line: int | None = None
        last_line = 0
        chunk_section = section
        for idx, line in enumerate(page.text.split("\n"), start=1):
            m = _HEADING.match(line)
            if m:
                _emit(out, buf, page.number, start_line, last_line, chunk_section)
                buf, start_line = [], None
                section = m.group(1)[:300]
                chunk_section = section
            if not line.strip() and not buf:
                continue
            if start_line is None:
                start_line = idx
            buf.append(line)
            last_line = idx
            if sum(len(x) + 1 for x in buf) >= MAX_CHUNK_CHARS:
                _emit(out, buf, page.number, start_line, last_line, chunk_section)
                buf, start_line = [], None
            if len(out) >= MAX_CHUNKS:
                return out
        _emit(out, buf, page.number, start_line, last_line, chunk_section)
    return out[:MAX_CHUNKS]
