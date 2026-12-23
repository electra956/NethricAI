"""DOCX assessment report: typed model → python-docx rendering → validation.

The ``ReportModel`` is assembled only from stored records (engagement, coverage, mapping,
candidates, confirmed Phase 1 ``Finding``s, evidence metadata). Rendering never reads
evidence bytes, and every string passes ``redact_text``. ``validate_docx`` re-opens the
generated file and checks it against the model: every confirmed finding, severity and
evidence reference is present in the reviewed-findings section, unconfirmed items appear
only in their own section, coverage numbers match, and no secret-shaped text is present.
"""

from __future__ import annotations

import io
import re
from datetime import datetime
from typing import Any

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.shared import Pt, RGBColor
from pydantic import Field

from secassess.contracts.common import FrozenModel
from secassess.contracts.evidence import INTEGRITY_SCOPE_NOTE
from secassess.security.redaction import redact_text

FINDINGS_HEADING = "6. Reviewed findings"
UNCONFIRMED_HEADING = "7. Unconfirmed observations (not findings)"
_GREEN = RGBColor(0x00, 0x8F, 0x64)  # print-safe darker venom green
_VIOLET = RGBColor(0x5B, 0x3D, 0xD9)


class EvidenceRef(FrozenModel):
    id: str
    sha256: str
    capability: str
    summary: str


class ReportFinding(FrozenModel):
    id: str
    title: str
    severity: str
    severity_justification: str
    description: str
    domain: str
    feature_labels: tuple[str, ...]
    test_case_ids: tuple[str, ...]
    evidence: tuple[EvidenceRef, ...]
    risk_rationale: str
    remediation: tuple[str, ...]
    retest_status: str
    auditor: str
    reviewer: str
    limitations: tuple[str, ...]


class UnconfirmedItem(FrozenModel):
    title: str
    domain: str
    state: str
    note: str


class ReportModel(FrozenModel):
    report_id: str
    generated_at: datetime
    project: dict[str, str]
    engagement: dict[str, Any]
    scope: dict[str, list[str]]
    methodology: dict[str, list[str]]
    executive: dict[str, Any]
    features: list[dict[str, Any]]
    coverage: dict[str, Any]
    coverage_rows: list[dict[str, Any]]
    findings: tuple[ReportFinding, ...]
    unconfirmed: tuple[UnconfirmedItem, ...]
    limitations: tuple[str, ...] = Field(min_length=1)
    simulated: bool


def _r(text: Any) -> str:
    return redact_text(str(text))[0]


def _table(doc: Any, header: list[str], rows: list[list[Any]]) -> None:
    t = doc.add_table(rows=1, cols=len(header))
    t.style = "Table Grid"
    for i, h in enumerate(header):
        cell = t.rows[0].cells[i]
        cell.text = h
        for run in cell.paragraphs[0].runs:
            run.bold = True
    for row in rows:
        cells = t.add_row().cells
        for i, v in enumerate(row):
            cells[i].text = _r(v)


def _ratio(r: dict[str, Any]) -> str:
    if r.get("value") is None:
        return f"n/a ({r['numerator']}/{r['denominator']})"
    return f"{round(r['value'] * 100, 1)}% ({r['numerator']}/{r['denominator']})"


def render_docx(m: ReportModel) -> bytes:
    doc = Document()
    styles = doc.styles
    styles["Normal"].font.name = "Calibri"
    styles["Normal"].font.size = Pt(10.5)
    doc.core_properties.title = _r(f"Security assessment report - {m.engagement['name']}")
    doc.core_properties.author = "Nethric AI (secassess)"
    doc.core_properties.subject = f"report {m.report_id}"

    title = doc.add_heading(_r(f"Security Assessment Report: {m.engagement['name']}"), 0)
    title.alignment = WD_ALIGN_PARAGRAPH.LEFT
    p = doc.add_paragraph()
    run = p.add_run(f"Report {m.report_id} · generated {m.generated_at.isoformat()} · "
                    f"project {m.project['name']}")
    run.font.color.rgb = _VIOLET
    if m.simulated:
        warn = doc.add_paragraph().add_run(
            "SIMULATED TARGET: this engagement ran against an isolated lab fixture. Results "
            "demonstrate the workflow and do not describe a real system.")
        warn.bold = True

    doc.add_heading("1. Executive summary", 1)
    e = m.executive
    doc.add_paragraph(_r(
        f"{e['confirmed']} reviewed finding(s) were confirmed by an independent human reviewer "
        f"({', '.join(f'{k}: {v}' for k, v in e['by_severity'].items()) or 'none'}). "
        f"{e['unconfirmed']} candidate(s) remain unconfirmed and are listed separately. "
        f"Coverage of mapped review objectives: {_ratio(m.coverage['coverage'])}; "
        f"pass rate: {_ratio(m.coverage['pass_rate'])}. {e['observations']} observations and "
        f"{e['evidence']} evidence items were recorded under approved capabilities."))

    doc.add_heading("2. Scope and authorization", 1)
    eng = m.engagement
    _table(doc, ["Field", "Value"], [
        ["Engagement", f"{eng['name']} (v{eng['version']})"],
        ["Environment", eng["environment"]],
        ["Authorization reference", eng["authorization_reference"]],
        ["Window", f"{eng['window_start']} to {eng['window_end']}"],
        ["Pinned scope digest", eng["digest"]],
        ["Included", "; ".join(m.scope["include"]) or "-"],
        ["Excluded", "; ".join(m.scope["exclude"]) or "-"],
        ["Lab hosts", "; ".join(m.scope["lab_hosts"]) or "-"],
    ])

    doc.add_heading("3. Methodology", 1)
    for label, key in (("Capabilities used", "capabilities"), ("Reviewed prompts", "prompts"),
                       ("Reviewed skills", "skills"), ("Controls", "controls")):
        doc.add_paragraph(_r(f"{label}: {', '.join(m.methodology.get(key, [])) or '-'}"),
                          style="List Bullet")

    doc.add_heading("4. Feature map", 1)
    _table(doc, ["Feature", "Type", "Endpoints", "Authentication", "Basis"],
           [[f["label"], f["type"], ", ".join(f["endpoints"][:8]),
             ", ".join(f["auth"]) or "unknown", f["basis"]] for f in m.features])

    doc.add_heading("5. Coverage", 1)
    c = m.coverage
    doc.add_paragraph(_r(
        f"Mapped objective pairs: {c['total']}; in scope: {c['in_scope']}; conclusive: "
        f"{c['conclusive']}; open: {c['open']}. Coverage = (passed + failed) / "
        f"(total - not applicable) = {_ratio(c['coverage'])}."))
    _table(doc, ["Feature", "Objectives", "Rollup", "Coverage"],
           [[r["feature"], r["total"], r["rollup"], _ratio(r["coverage"])]
            for r in m.coverage_rows])

    doc.add_heading(FINDINGS_HEADING, 1)
    if not m.findings:
        doc.add_paragraph("No findings were confirmed by independent review.")
    for f in m.findings:
        h = doc.add_heading(_r(f"{f.title} [{f.severity.upper()}]"), 2)
        for run in h.runs:
            run.font.color.rgb = _GREEN
        _table(doc, ["Field", "Value"], [
            ["Finding id", f.id], ["Severity", f.severity],
            ["Severity justification", f.severity_justification],
            ["Domain", f.domain], ["Features", ", ".join(f.feature_labels)],
            ["Test objectives", ", ".join(f.test_case_ids)],
            ["Independent audit", f.auditor], ["Reviewer", f.reviewer],
            ["Retest status", f.retest_status],
        ])
        doc.add_paragraph(_r(f.description))
        doc.add_paragraph(_r(f"Risk rationale: {f.risk_rationale}"))
        doc.add_paragraph("Evidence references:")
        for ev in f.evidence:
            doc.add_paragraph(_r(f"{ev.id} sha256:{ev.sha256} ({ev.capability}) "
                                 f"{ev.summary}"), style="List Bullet")
        doc.add_paragraph("Remediation:")
        for step in f.remediation:
            doc.add_paragraph(_r(step), style="List Bullet")
        doc.add_paragraph(_r("Limitations: " + "; ".join(f.limitations)))

    doc.add_heading(UNCONFIRMED_HEADING, 1)
    doc.add_paragraph("These candidates were not confirmed by independent review. They are not "
                      "findings and must not be reported as such.")
    _table(doc, ["Candidate", "Domain", "State", "Note"],
           [[u.title, u.domain, u.state, u.note] for u in m.unconfirmed])

    doc.add_heading("8. Assessment limitations", 1)
    for lim in m.limitations:
        doc.add_paragraph(_r(lim), style="List Bullet")
    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()


def docx_text(data: bytes) -> list[str]:
    """Paragraph and table text in document order (tables appended after their position)."""
    doc = Document(io.BytesIO(data))
    out: list[str] = []
    body = doc.element.body
    for child in body.iterchildren():
        tag = child.tag.rsplit("}", 1)[-1]
        if tag == "p":
            out.append("".join(t.text or "" for t in child.iter() if t.tag.endswith("}t")))
        elif tag == "tbl":
            for tc in child.iter():
                if tc.tag.endswith("}tc"):
                    out.append("".join(t.text or "" for t in tc.iter() if t.tag.endswith("}t")))
    return out


_SECRET_SHAPES = re.compile(
    r"\bbearer\s+[a-z0-9._~+/=-]{8,}|\beyJ[a-zA-Z0-9_-]{5,}\.[a-zA-Z0-9_-]{5,}\."
    r"|-----BEGIN [A-Z ]*PRIVATE KEY|\bsk-[A-Za-z0-9_-]{16,}", re.I)


def validate_docx(data: bytes, m: ReportModel, forbidden: tuple[str, ...] = ()) -> list[str]:
    problems: list[str] = []
    try:
        lines = docx_text(data)
    except Exception:
        return ["document does not open"]
    text = "\n".join(lines)
    try:
        i_find = lines.index(FINDINGS_HEADING)
        i_unconf = lines.index(UNCONFIRMED_HEADING)
    except ValueError:
        return ["required report sections are missing"]
    findings_part = "\n".join(lines[i_find:i_unconf])
    unconf_part = "\n".join(lines[i_unconf:])
    for f in m.findings:
        for needle in (f.id, f.title, f.severity, f.severity_justification):
            if needle not in findings_part:
                problems.append(f"finding {f.id}: '{needle[:40]}' missing")
        for ev in f.evidence:
            if f"{ev.id} sha256:{ev.sha256}" not in findings_part:
                problems.append(f"finding {f.id}: evidence {ev.id} reference missing")
    for u in m.unconfirmed:
        if u.title in findings_part:
            problems.append(f"unconfirmed '{u.title[:40]}' appears among reviewed findings")
        if u.title not in unconf_part:
            problems.append(f"unconfirmed '{u.title[:40]}' missing from its section")
    cov = m.coverage["coverage"]
    if f"{cov['numerator']}/{cov['denominator']}" not in text:
        problems.append("coverage figures do not match the stored coverage")
    if f"{m.executive['confirmed']} reviewed finding(s)" not in text:
        problems.append("executive summary count does not match")
    if _SECRET_SHAPES.search(text):
        problems.append("secret-shaped text present")
    for s in forbidden:
        if s and s in text:
            problems.append("protected material present")
    if INTEGRITY_SCOPE_NOTE not in text:
        problems.append("integrity scope note missing")
    return problems
