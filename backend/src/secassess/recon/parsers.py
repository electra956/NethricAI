"""Import-format parsers. Pure functions over bytes: no network, no file paths, no eval.

Malformed input rejects the *whole* import (fail safe) instead of partially importing.
HAR request headers, cookies and bodies are ignored entirely; response headers are
reduced by ``sanitize_response_headers`` before any module sees them.
"""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Callable
from enum import StrEnum
from typing import Any

from pydantic import ValidationError

from .records import (
    MAX_RECORDS,
    MAX_SCRIPT_CHARS,
    DomainRecord,
    EndpointRecord,
    HttpRecord,
    InventoryDocument,
    InventoryRecord,
    ScriptRecord,
    ServiceRecord,
)
from .sanitize import sanitize_response_headers

MAX_IMPORT_BYTES = 5_000_000
_JS_TYPES = ("javascript", "ecmascript")


class ImportFormat(StrEnum):
    RECORDS_JSON = "records_json"  # {"records": [...]} normalised inventory export
    LINES = "lines"  # one hostname or URL per line (passive subdomain lists, URL lists)
    SERVICES_CSV = "services_csv"  # host,port[,protocol,service]
    HAR = "har"  # HAR 1.2 export from an analyst's own browser session


class ImportParseError(ValueError):
    pass


StopCheck = Callable[[], bool]


def _never() -> bool:
    return False


def _sanitize(rec: InventoryRecord) -> InventoryRecord:
    if isinstance(rec, HttpRecord):
        return rec.model_copy(update={"headers": sanitize_response_headers(rec.headers)})
    return rec


def _records_json(text: str) -> list[InventoryRecord]:
    try:
        doc = InventoryDocument.model_validate_json(text)
    except ValidationError as exc:
        n = exc.error_count()
        raise ImportParseError(f"records_json failed validation ({n} errors)") from None
    return [_sanitize(r) for r in doc.records]


def _lines(text: str, should_stop: StopCheck) -> list[InventoryRecord]:
    out: list[InventoryRecord] = []
    for raw in text.splitlines():
        if should_stop():
            break
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        try:
            if "://" in line:
                out.append(EndpointRecord(url=line))
            else:
                name = line.lower().rstrip(".")
                out.append(DomainRecord(name=name[2:] if name.startswith("*.") else name))
        except ValidationError:
            raise ImportParseError("invalid line in lines import") from None
    return out


def _services_csv(text: str, should_stop: StopCheck) -> list[InventoryRecord]:
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames or not {"host", "port"} <= {f.strip() for f in reader.fieldnames}:
        raise ImportParseError("services_csv requires 'host' and 'port' columns")
    out: list[InventoryRecord] = []
    for row in reader:
        if should_stop():
            break
        clean = {k.strip(): (v or "").strip() for k, v in row.items() if k}
        try:
            out.append(
                ServiceRecord(
                    host=clean["host"].lower(),
                    port=int(clean["port"]),
                    protocol=(clean.get("protocol") or "tcp").lower(),
                    service=(clean.get("service") or None),
                )
            )
        except (ValueError, ValidationError):
            raise ImportParseError("invalid row in services_csv import") from None
    return out


def _har(text: str, should_stop: StopCheck) -> list[InventoryRecord]:
    try:
        data: Any = json.loads(text)
        entries = data["log"]["entries"]
        if not isinstance(entries, list):
            raise TypeError
    except (ValueError, KeyError, TypeError):
        raise ImportParseError("not a HAR 1.2 document (log.entries missing)") from None
    out: list[InventoryRecord] = []
    for entry in entries:
        if should_stop():
            break
        try:
            req, resp = entry["request"], entry["response"]
            url, method = str(req["url"]), str(req.get("method", "GET")).upper()
            headers = {str(h["name"]): str(h["value"]) for h in resp.get("headers", [])}
            content = resp.get("content", {}) or {}
            mime = str(content.get("mimeType", "")).lower()
            out.append(
                HttpRecord(
                    url=url,
                    method=method,
                    status=int(resp["status"]) if int(resp.get("status", 0)) >= 100 else None,
                    headers=sanitize_response_headers(headers),
                    resource_type=str(entry.get("_resourceType", "document"))[:40],
                )
            )
            text_body = content.get("text")
            if (
                any(t in mime for t in _JS_TYPES)
                and isinstance(text_body, str)
                and content.get("encoding") != "base64"
            ):
                out.append(ScriptRecord(url=url, content=text_body[:MAX_SCRIPT_CHARS]))
        except (KeyError, TypeError, ValueError, ValidationError):
            raise ImportParseError("invalid HAR entry") from None
    return out


def parse_import(
    fmt: ImportFormat, data: bytes, should_stop: StopCheck = _never
) -> list[InventoryRecord]:
    if len(data) > MAX_IMPORT_BYTES:
        raise ImportParseError(f"import exceeds {MAX_IMPORT_BYTES} bytes")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise ImportParseError("import must be UTF-8 text") from None
    if fmt is ImportFormat.RECORDS_JSON:
        records = _records_json(text)
    elif fmt is ImportFormat.LINES:
        records = _lines(text, should_stop)
    elif fmt is ImportFormat.SERVICES_CSV:
        records = _services_csv(text, should_stop)
    elif fmt is ImportFormat.HAR:
        records = _har(text, should_stop)
    else:  # pragma: no cover - exhaustive enum
        raise ImportParseError("unsupported format")
    if len(records) > MAX_RECORDS:
        raise ImportParseError(f"import exceeds {MAX_RECORDS} records")
    return records
