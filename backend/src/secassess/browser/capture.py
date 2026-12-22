"""Minimal, sanitized capture of browser activity.

Form capture keeps schema only (name, type, required, autocomplete). Field values are
never read by the drivers and, should a driver return one anyway, are dropped here:
``FormField`` has no value attribute and only whitelisted keys are copied.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Any

from secassess.contracts.recon import FormField, FormSchema, NavigationRecord, RequestMetadata
from secassess.recon.records import (
    MAX_SCRIPT_CHARS,
    EndpointRecord,
    FormRecord,
    HttpRecord,
    InventoryRecord,
    ScriptRecord,
)
from secassess.recon.sanitize import clean_text, sanitize_url

MAX_FORMS = 50
MAX_FIELDS = 200
_TOKEN = re.compile(r"[^a-z0-9_-]")


def _token(value: Any, default: str, limit: int) -> str:
    text = _TOKEN.sub("", str(value or "").lower())[:limit]
    return text or default


def sanitize_forms(raw_forms: Sequence[dict[str, Any]], page_url: str) -> tuple[FormSchema, ...]:
    page = sanitize_url(page_url)
    if page is None:
        return ()
    out: list[FormSchema] = []
    for raw in list(raw_forms)[:MAX_FORMS]:
        if not isinstance(raw, dict):
            continue
        action = sanitize_url(str(raw.get("action") or page.url), base=page.url)
        fields: list[FormField] = []
        for f in list(raw.get("fields") or [])[:MAX_FIELDS]:
            if not isinstance(f, dict):
                continue
            # Only these four keys are ever read. "value", "defaultValue" etc. are ignored.
            fields.append(
                FormField(
                    name=clean_text(str(f.get("name") or ""), 200) or "",
                    type=_token(f.get("type"), "text", 40),
                    required=bool(f.get("required")),
                    autocomplete=clean_text(str(f["autocomplete"]), 60)
                    if f.get("autocomplete")
                    else None,
                )
            )
        out.append(
            FormSchema(
                page_url=page.url,
                action=action.url if action else page.url,
                method=_token(raw.get("method"), "get", 10).upper(),
                fields=tuple(fields),
            )
        )
    return tuple(out)


def capture_records(
    navigation: NavigationRecord,
    requests: Sequence[RequestMetadata],
    scripts: Sequence[tuple[str, str]],
) -> list[InventoryRecord]:
    """Convert sanitized capture into the inventory records the recon modules consume."""
    records: list[InventoryRecord] = []
    for r in requests:
        if r.outcome == "permitted" and r.status is not None:
            records.append(
                HttpRecord(
                    url=r.url,
                    method=r.method,
                    status=r.status,
                    headers=r.response_headers,
                    title=navigation.title if r.url == navigation.url else None,
                    resource_type=r.resource_type,
                )
            )
        elif r.outcome == "blocked" and r.url.startswith(("http://", "https://")):
            records.append(
                EndpointRecord(
                    url=r.url,
                    method=r.method,
                    note=f"request blocked by workspace guard: {r.block_reason}",
                )
            )
    for url, content in scripts:
        records.append(ScriptRecord(url=url, content=content[:MAX_SCRIPT_CHARS]))
    for form in navigation.forms:
        records.append(FormRecord(form=form))
    return records
