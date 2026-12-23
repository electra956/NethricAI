import React, { useCallback, useEffect, useState } from "react";
import { BookOpen, Brain, GitPullRequestArrow, Search, Upload } from "lucide-react";
import { apiFetch, ApiError } from "../../api.ts";
import type {
  Engagement,
  KCandidate,
  KCollection,
  KDocument,
  KHit,
  MemoryItemData,
  Project,
} from "../../types.ts";

interface Props {
  project: Project;
  engagements: Engagement[];
}

const STATUS_STYLE: Record<string, string> = {
  pending_review: "text-amber-300 border-amber-500/40",
  approved: "text-emerald-300 border-emerald-500/40",
  rejected: "text-rose-300 border-rose-500/40",
  revoked: "text-orange-300 border-orange-500/40",
  deleted: "text-slate-500 border-slate-700",
  proposed: "text-amber-300 border-amber-500/40",
  superseded: "text-slate-400 border-slate-600",
  active: "text-emerald-300 border-emerald-500/40",
};

const Badge: React.FC<{ s: string }> = ({ s }) => (
  <span className={`rounded border px-1.5 py-0.5 text-[10px] ${STATUS_STYLE[s] ?? "text-slate-300 border-slate-600"}`}>
    {s.replace(/_/g, " ")}
  </span>
);

const FORMAT_BY_EXT: Record<string, string> = {
  pdf: "application/pdf",
  md: "text/markdown",
  markdown: "text/markdown",
  txt: "text/plain",
};

async function fileToBase64(f: File): Promise<string> {
  const buf = new Uint8Array(await f.arrayBuffer());
  let bin = "";
  for (let i = 0; i < buf.length; i += 0x8000) {
    bin += String.fromCharCode(...buf.subarray(i, i + 0x8000));
  }
  return btoa(bin);
}

export const KnowledgeHubView: React.FC<Props> = ({ project, engagements }) => {
  const [cols, setCols] = useState<KCollection[]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [docs, setDocs] = useState<KDocument[]>([]);
  const [hits, setHits] = useState<KHit[]>([]);
  const [query, setQuery] = useState("");
  const [cands, setCands] = useState<KCandidate[]>([]);
  const [memory, setMemory] = useState<MemoryItemData[]>([]);
  const [msg, setMsg] = useState<string | null>(null);
  const [newCol, setNewCol] = useState({ name: "", visibility: "project" });
  const [upload, setUpload] = useState({ title: "", source_type: "checklist" });
  const [file, setFile] = useState<File | null>(null);
  const [mem, setMem] = useState({ kind: "methodology_note", title: "", body: "" });

  const run = async (fn: () => Promise<unknown>, ok?: string) => {
    setMsg(null);
    try {
      await fn();
      if (ok) setMsg(ok);
    } catch (e) {
      setMsg(e instanceof ApiError ? e.message : "Request failed");
    }
  };

  const load = useCallback(async () => {
    const [c, k, m] = await Promise.all([
      apiFetch<KCollection[]>("/api/v1/knowledge/collections"),
      apiFetch<KCandidate[]>("/api/v1/knowledge/graph/candidates"),
      apiFetch<MemoryItemData[]>(`/api/v1/projects/${project.id}/memory`),
    ]);
    setCols(c);
    setCands(k);
    setMemory(m);
    setSelected((s) => s ?? c[0]?.id ?? null);
  }, [project.id]);

  const loadDocs = useCallback(async () => {
    if (!selected) return setDocs([]);
    setDocs(await apiFetch<KDocument[]>(`/api/v1/knowledge/collections/${selected}/documents`));
  }, [selected]);

  useEffect(() => {
    load().catch(() => {});
  }, [load]);
  useEffect(() => {
    loadDocs().catch(() => {});
  }, [loadDocs]);

  const refresh = () => {
    load().catch(() => {});
    loadDocs().catch(() => {});
  };

  const docAction = (id: string, action: string, needsReason = false) =>
    run(async () => {
      const reason = needsReason ? window.prompt(`Reason to ${action}`) : null;
      if (needsReason && !reason) return;
      await apiFetch(`/api/v1/knowledge/documents/${id}/${action}`, {
        method: "POST",
        body: needsReason ? JSON.stringify({ reason }) : undefined,
      });
      refresh();
    }, `Document ${action} recorded (audited).`);

  return (
    <div className="space-y-5">
      <div>
        <h2 className="text-xl font-semibold text-white">Knowledge Hub</h2>
        <p className="text-sm text-slate-400">
          Approved reference material, permission-filtered hybrid retrieval with citations,
          reviewed knowledge-graph relationships and private-by-default project memory.
          Retrieved text is untrusted data and never grants tools or authority.
        </p>
      </div>
      {msg && <div className="rounded-lg border border-slate-700 bg-slate-900 p-2 text-xs text-slate-300">{msg}</div>}

      <div className="grid gap-4 xl:grid-cols-[300px_minmax(0,1fr)]">
        <div className="card space-y-3 p-3 text-xs">
          <div className="flex items-center gap-2 font-semibold text-slate-200">
            <BookOpen className="h-4 w-4 text-cyan-400" /> Collections
          </div>
          {cols.map((c) => (
            <button
              key={c.id}
              type="button"
              onClick={() => setSelected(c.id)}
              className={`flex w-full items-center gap-2 rounded px-2 py-1.5 text-left ${
                c.id === selected ? "bg-cyan-500/10 ring-1 ring-cyan-500/40" : "hover:bg-slate-800/60"
              }`}
            >
              <span className="flex-1 text-slate-100">{c.name}</span>
              <span className="text-[10px] text-slate-500">{c.visibility}</span>
              <Badge s={c.status} />
            </button>
          ))}
          <div className="space-y-1.5 border-t border-slate-800 pt-2">
            <input className="input !py-1 text-xs" placeholder="new collection name" value={newCol.name}
              onChange={(e) => setNewCol({ ...newCol, name: e.target.value })} />
            <div className="flex gap-1.5">
              <select className="input !py-1 text-xs" value={newCol.visibility}
                onChange={(e) => setNewCol({ ...newCol, visibility: e.target.value })}>
                <option value="project">project</option>
                <option value="private">private (only me)</option>
                <option value="global">global (admins)</option>
              </select>
              <button type="button" className="btn-secondary !py-1 text-xs" disabled={!newCol.name.trim()}
                onClick={() => run(async () => {
                  await apiFetch("/api/v1/knowledge/collections", {
                    method: "POST",
                    body: JSON.stringify({
                      name: newCol.name.trim(), visibility: newCol.visibility,
                      project_id: newCol.visibility === "global" ? null : project.id,
                    }),
                  });
                  setNewCol({ name: "", visibility: "project" });
                  refresh();
                }, "Collection created.")}>
                Create
              </button>
            </div>
          </div>
        </div>

        <div className="space-y-4">
          <div className="card p-3 text-xs">
            <div className="mb-2 flex items-center gap-2 font-semibold text-slate-200">
              <Upload className="h-4 w-4 text-cyan-400" /> Documents
              <span className="text-[10px] font-normal text-slate-500">declared formats: PDF, Markdown, plain text</span>
            </div>
            {selected && (
              <div className="mb-3 flex flex-wrap items-center gap-1.5">
                <input className="input !w-56 !py-1 text-xs" placeholder="title" value={upload.title}
                  onChange={(e) => setUpload({ ...upload, title: e.target.value })} />
                <select className="input !w-36 !py-1 text-xs" value={upload.source_type}
                  onChange={(e) => setUpload({ ...upload, source_type: e.target.value })}>
                  {["book", "pdf", "personal_note", "checklist", "research", "sop", "agent_skill"].map((s) => (
                    <option key={s} value={s}>{s.replace(/_/g, " ")}</option>
                  ))}
                </select>
                <input type="file" accept=".pdf,.md,.markdown,.txt" className="text-[11px] text-slate-400"
                  onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
                <button type="button" className="btn-secondary !py-1 text-xs" disabled={!file || !upload.title.trim()}
                  onClick={() => run(async () => {
                    if (!file) return;
                    const ext = file.name.split(".").pop()?.toLowerCase() ?? "";
                    const res = await apiFetch<{ job: { status: string; error: string | null } }>(
                      `/api/v1/knowledge/collections/${selected}/documents`, {
                        method: "POST",
                        body: JSON.stringify({
                          title: upload.title.trim(), source_type: upload.source_type,
                          declared_format: FORMAT_BY_EXT[ext] ?? "text/plain",
                          content_base64: await fileToBase64(file),
                        }),
                      });
                    setMsg(`Indexing job ${res.job.status}${res.job.error ? `: ${res.job.error}` : ""}. Awaiting review.`);
                    setUpload({ ...upload, title: "" });
                    refresh();
                  })}>
                  Upload &amp; index
                </button>
              </div>
            )}
            <table className="w-full text-left text-[11px]">
              <thead className="text-slate-500">
                <tr><th className="py-1">Title</th><th>Type</th><th>Status</th><th>Chunks</th><th>Notes</th><th /></tr>
              </thead>
              <tbody className="text-slate-300">
                {docs.map((d) => (
                  <tr key={d.id} className="border-t border-slate-800 align-top">
                    <td className="py-1 pr-2">{d.title}<div className="font-mono text-[9px] text-slate-600">{d.sha256.slice(0, 16)}…</div></td>
                    <td>{d.source_type.replace(/_/g, " ")}</td>
                    <td><Badge s={d.status} /></td>
                    <td>{d.chunk_count}{d.page_count ? ` / ${d.page_count}p` : ""}</td>
                    <td className="max-w-[14rem] text-[10px] text-amber-300/80">{d.limitations.slice(0, 2).join("; ")}</td>
                    <td className="space-x-1 whitespace-nowrap">
                      {d.status === "pending_review" && (
                        <>
                          <button type="button" className="text-emerald-300 hover:underline" onClick={() => docAction(d.id, "approve")}>approve</button>
                          <button type="button" className="text-rose-300 hover:underline" onClick={() => docAction(d.id, "reject", true)}>reject</button>
                        </>
                      )}
                      {d.status === "approved" && (
                        <button type="button" className="text-orange-300 hover:underline" onClick={() => docAction(d.id, "revoke", true)}>revoke</button>
                      )}
                      {d.status !== "deleted" && (
                        <>
                          <button type="button" className="text-slate-400 hover:underline" onClick={() => docAction(d.id, "reindex")}>re-index</button>
                          <button type="button" className="text-slate-500 hover:underline" onClick={() => docAction(d.id, "delete", true)}>delete</button>
                        </>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="card p-3 text-xs">
            <div className="mb-2 flex items-center gap-2 font-semibold text-slate-200">
              <Search className="h-4 w-4 text-cyan-400" /> Search (hybrid, permission-filtered)
            </div>
            <div className="flex gap-1.5">
              <input className="input !py-1 text-xs" placeholder="e.g. account lockout after failed logins" value={query}
                onChange={(e) => setQuery(e.target.value)} />
              <button type="button" className="btn-primary !py-1 text-xs" disabled={!query.trim()}
                onClick={() => run(async () => {
                  const r = await apiFetch<{ hits: KHit[] }>("/api/v1/knowledge/search", {
                    method: "POST", body: JSON.stringify({ query, top_k: 5 }),
                  });
                  setHits(r.hits);
                })}>
                Search
              </button>
            </div>
            <div className="mt-2 space-y-1.5">
              {hits.map((h) => (
                <div key={h.citation.chunk_id} className="rounded border border-slate-800 bg-slate-950/50 p-2">
                  <div className="flex items-center gap-2 text-[11px]">
                    <span className="font-medium text-slate-100">{h.citation.document_title}</span>
                    <span className="text-slate-500">{h.locator}</span>
                    {h.suspicious_instructions.length > 0 && (
                      <span className="rounded border border-rose-500/50 px-1 text-[9px] text-rose-300"
                        title="Instruction-like text: treated as data, never followed">
                        ⚠ {h.suspicious_instructions.join(", ")}
                      </span>
                    )}
                    <span className="ml-auto text-[10px] text-slate-500">kw {h.keyword_score} · vec {h.vector_score}</span>
                  </div>
                  <div className="mt-1 text-[11px] italic text-slate-400">“{h.citation.quote}”</div>
                </div>
              ))}
            </div>
          </div>

          <div className="grid gap-4 lg:grid-cols-2">
            <div className="card p-3 text-xs">
              <div className="mb-2 flex items-center gap-2 font-semibold text-slate-200">
                <GitPullRequestArrow className="h-4 w-4 text-cyan-400" /> Relationship review ({cands.length})
              </div>
              <p className="mb-2 text-[10px] text-slate-500">Extracted from approved documents; unused until a reviewer approves.</p>
              <div className="max-h-64 space-y-1 overflow-y-auto">
                {cands.map((c) => (
                  <div key={c.id} className="flex items-center gap-1.5 rounded border border-slate-800 p-1.5 text-[11px]">
                    <span className="flex-1 text-slate-300">{c.source_label} <span className="text-slate-500">→ {c.kind} →</span> {c.target_label}</span>
                    {[true, false].map((approve) => (
                      <button key={String(approve)} type="button"
                        className={approve ? "text-emerald-300 hover:underline" : "text-rose-300 hover:underline"}
                        onClick={() => run(async () => {
                          await apiFetch(`/api/v1/knowledge/graph/edges/${c.id}/review`, {
                            method: "POST", body: JSON.stringify({ approve }),
                          });
                          refresh();
                        })}>
                        {approve ? "approve" : "reject"}
                      </button>
                    ))}
                  </div>
                ))}
              </div>
            </div>

            <div className="card p-3 text-xs">
              <div className="mb-2 flex items-center gap-2 font-semibold text-slate-200">
                <Brain className="h-4 w-4 text-cyan-400" /> Project memory (private by default)
              </div>
              <div className="max-h-40 space-y-1 overflow-y-auto">
                {memory.map((m) => (
                  <div key={m.id} className="flex items-center gap-1.5 rounded border border-slate-800 p-1.5 text-[11px]">
                    <span className="flex-1 text-slate-300">{m.title} <span className="text-slate-500">v{m.version} · {m.visibility}</span></span>
                    <Badge s={m.status} />
                    {m.status === "proposed" && (
                      <button type="button" className="text-emerald-300 hover:underline"
                        onClick={() => run(async () => {
                          await apiFetch(`/api/v1/projects/${project.id}/memory/${m.id}/review`, {
                            method: "POST", body: JSON.stringify({ approve: true }),
                          });
                          refresh();
                        })}>
                        review
                      </button>
                    )}
                  </div>
                ))}
              </div>
              {engagements[0] && (
                <div className="mt-2 space-y-1.5 border-t border-slate-800 pt-2">
                  <input className="input !py-1 text-xs" placeholder="title" value={mem.title}
                    onChange={(e) => setMem({ ...mem, title: e.target.value })} />
                  <textarea className="input !py-1 text-xs" rows={2} placeholder="note (payloads and evasion methods are refused)"
                    value={mem.body} onChange={(e) => setMem({ ...mem, body: e.target.value })} />
                  <button type="button" className="btn-secondary !py-1 text-xs" disabled={mem.title.length < 3 || mem.body.length < 3}
                    onClick={() => run(async () => {
                      await apiFetch(`/api/v1/projects/${project.id}/memory`, {
                        method: "POST",
                        body: JSON.stringify({ ...mem, source_engagement_id: engagements[0].id }),
                      });
                      setMem({ kind: "methodology_note", title: "", body: "" });
                      refresh();
                    }, "Memory proposed (private, needs review).")}>
                    Propose methodology note
                  </button>
                </div>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
