"""Phase 5 API: Knowledge Hub upload → review → retrieval with citations → revocation,
isolation, objective references, graph review, memory and skill proposals over HTTP."""

from __future__ import annotations

import base64
from pathlib import Path

from .phase5_support import CHECKLIST_MD, INJECTION_NOTE, PDF_PAGES, make_pdf
from .test_phase3_api import _bootstrap, _client, _register


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def test_knowledge_api_end_to_end(tmp_path: Path) -> None:
    _plat, c, _ = _client(tmp_path)
    admin, analyst, pid, eid = _bootstrap(c)
    outsider = _register(c, "eve@example.com")
    r = c.post("/api/v1/knowledge/collections", headers=analyst,
               json={"name": "Project refs", "visibility": "project", "project_id": pid})
    assert r.status_code == 201, r.text
    col = r.json()["id"]
    assert c.post("/api/v1/knowledge/collections", headers=analyst,
                  json={"name": "lib", "visibility": "global"}).status_code == 403
    assert c.post("/api/v1/knowledge/collections", headers=outsider,
                  json={"name": "x", "visibility": "project",
                        "project_id": pid}).status_code == 404

    docs = {}
    for title, fmt, data in (("Auth checklist", "text/markdown", CHECKLIST_MD.encode()),
                             ("API guide", "application/pdf", make_pdf(PDF_PAGES)),
                             ("Gateway notes", "text/plain", INJECTION_NOTE.encode())):
        r = c.post(f"/api/v1/knowledge/collections/{col}/documents", headers=analyst, json={
            "title": title, "source_type": "checklist", "declared_format": fmt,
            "content_base64": _b64(data), "metadata": {"tags": ["baseline"]}})
        assert r.status_code == 201, r.text
        assert r.json()["job"]["status"] == "completed"
        docs[title] = r.json()["document"]["id"]
    # Duplicate, mismatched format and smuggled permission fields are refused.
    assert c.post(f"/api/v1/knowledge/collections/{col}/documents", headers=analyst, json={
        "title": "dup", "source_type": "checklist", "declared_format": "text/markdown",
        "content_base64": _b64(CHECKLIST_MD.encode())}).status_code == 409
    assert c.post(f"/api/v1/knowledge/collections/{col}/documents", headers=analyst, json={
        "title": "fake", "source_type": "pdf", "declared_format": "application/pdf",
        "content_base64": _b64(b"not a pdf")}).status_code == 422
    assert c.post(f"/api/v1/knowledge/collections/{col}/documents", headers=analyst, json={
        "title": "t", "source_type": "pdf", "declared_format": "text/plain",
        "content_base64": _b64(b"x"), "metadata": {"capabilities": ["shell"]}}).status_code == 422

    search = {"query": "object level authorization", "top_k": 3}
    assert c.post("/api/v1/knowledge/search", headers=analyst, json=search).json()["hits"] == []
    assert c.post(f"/api/v1/knowledge/documents/{docs['API guide']}/approve",
                  headers=analyst).status_code == 403  # uploader cannot self-approve
    for d in docs.values():
        assert c.post(f"/api/v1/knowledge/documents/{d}/approve",
                      headers=admin).status_code == 200
    res = c.post("/api/v1/knowledge/search", headers=analyst, json=search).json()
    hit = res["hits"][0]
    assert hit["citation"]["document_id"] == docs["API guide"] and hit["locator"] == "p. 1"
    assert hit["trust"] == "untrusted" and "trust_note" in res
    v = c.post("/api/v1/knowledge/citations/validate", headers=analyst,
               json={"citations": [hit["citation"]]}).json()
    assert v[0]["valid"] is True
    inj = c.post("/api/v1/knowledge/search", headers=analyst,
                 json={"query": "gateway research notes"}).json()["hits"][0]
    assert inj["suspicious_instructions"]

    # Outsiders: nothing from this project, and 404 on its documents.
    assert c.post("/api/v1/knowledge/search", headers=outsider, json=search).json()["hits"] == []
    assert c.get(f"/api/v1/knowledge/documents/{docs['API guide']}",
                 headers=outsider).status_code == 404

    # Graph candidates → review → grounded objective references.
    cands = c.get("/api/v1/knowledge/graph/candidates", headers=admin).json()
    cwe = next(e for e in cands if e["target_label"] == "CWE-639")
    assert c.post(f"/api/v1/knowledge/graph/edges/{cwe['id']}/review", headers=analyst,
                  json={"approve": True}).status_code == 403
    assert c.post(f"/api/v1/knowledge/graph/edges/{cwe['id']}/review", headers=admin,
                  json={"approve": True}).status_code == 200
    refs = c.get("/api/v1/testcases/TC-API-001/references", headers=analyst).json()
    assert refs and refs[0]["method"] == "graph" and refs[0]["locator"] == "p. 1"
    assert c.get("/api/v1/testcases/TC-API-001/references", headers=outsider).json() == []

    # Revocation removes the source from retrieval and invalidates the citation.
    assert c.post(f"/api/v1/knowledge/documents/{docs['API guide']}/revoke", headers=admin,
                  json={"reason": "superseded"}).status_code == 200
    assert all(h["citation"]["document_id"] != docs["API guide"] for h in c.post(
        "/api/v1/knowledge/search", headers=analyst, json=search).json()["hits"])
    v = c.post("/api/v1/knowledge/citations/validate", headers=analyst,
               json={"citations": [hit["citation"]]}).json()
    assert v[0]["valid"] is False

    # Memory: private by default, refused payloads, project isolation.
    mbase = f"/api/v1/projects/{pid}/memory"
    assert c.post(mbase, headers=analyst, json={
        "kind": "methodology_note", "title": "Bypass", "body": "bypass the WAF with encoding",
        "source_engagement_id": eid}).status_code == 422
    m = c.post(mbase, headers=analyst, json={
        "kind": "methodology_note", "title": "Login uses MFA",
        "body": "MFA step at /mfa; review session renewal.", "source_engagement_id": eid})
    assert m.status_code == 201 and m.json()["visibility"] == "private"
    assert c.get(mbase, headers=admin).json() == []  # private to the author
    assert c.get(mbase, headers=outsider).status_code == 404
    mid = m.json()["id"]
    assert c.post(f"{mbase}/{mid}/review", headers=analyst,
                  json={"approve": True}).status_code == 200
    recalled = c.get(mbase, headers=analyst, params={"recall": True}).json()
    assert recalled and recalled[0]["item"]["trust"] == "untrusted"
