import React, { useMemo, useState } from "react";
import { apiFetch } from "../../api.ts";
import { Guard, KindBadge, PageHeader, Pill, label, useLoad } from "./kit.tsx";

interface TestCase {
  id: string;
  version: string;
  title: string;
  objective_area: string;
  security_objective: string;
  owasp: string[];
  cwe: string[];
  expected_secure_behavior: string[];
  evidence_requirements: string[];
  review_method: string;
  approval_requirement: string;
  limitations: string[];
  applicability: { feature_types: string[] };
}

interface Catalog {
  catalog_id: string;
  version: string;
  reviewed_by: string;
  note: string;
  test_cases: TestCase[];
}

interface Ref {
  method: string;
  via: string;
  document_title: string;
  locator: string;
  quote: string;
  citation: { document_sha256: string; chunk_sha256: string };
}

export const TestCasesView: React.FC = () => {
  const cat = useLoad<Catalog>(() => apiFetch<Catalog>("/api/v1/testcases"), []);
  const [area, setArea] = useState("all");
  const [sel, setSel] = useState<string | null>(null);
  const refs = useLoad<Ref[]>(
    () => (sel ? apiFetch<Ref[]>(`/api/v1/testcases/${sel}/references`) : Promise.resolve([])),
    [sel],
  );
  const areas = useMemo(() => [...new Set((cat.data?.test_cases ?? []).map((t) => t.objective_area))].sort(), [cat.data]);

  return (
    <div className="space-y-5">
      <PageHeader
        title="Test cases"
        subtitle="Versioned, reviewed review objectives. They describe what secure behaviour looks like and what evidence is needed. They contain no payloads or automated exploit steps."
      />
      <Guard load={cat}>
        {(c) => {
          const tcs = c.test_cases.filter((t) => area === "all" || t.objective_area === area);
          const cur = c.test_cases.find((t) => t.id === sel) ?? null;
          return (
            <div className="space-y-3">
              <div className="text-[11px] text-slate-400">
                Catalog <span className="font-mono text-slate-200">{c.catalog_id}@{c.version}</span> · reviewed by {c.reviewed_by} · {c.note}
              </div>
              <div className="flex flex-wrap gap-1">
                {["all", ...areas].map((a) => (
                  <button key={a} type="button" onClick={() => setArea(a)}
                    className={`rounded-md px-2.5 py-1 text-xs ${area === a ? "bg-cyan-400/15 text-cyan-200" : "text-slate-400 hover:bg-slate-800"}`}>
                    {label(a)}
                  </button>
                ))}
              </div>
              <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.2fr)]">
                <ul className="card max-h-[70vh] divide-y divide-slate-800/80 overflow-y-auto">
                  {tcs.map((t) => (
                    <li key={t.id}>
                      <button type="button" onClick={() => setSel(t.id)}
                        className={`w-full p-3 text-left text-xs ${sel === t.id ? "bg-cyan-400/10" : "hover:bg-slate-900"}`}>
                        <div className="flex items-center gap-2">
                          <span className="font-mono text-cyan-300">{t.id}</span>
                          <Pill tone={t.approval_requirement === "none" ? "muted" : "warn"}>{label(t.approval_requirement)}</Pill>
                        </div>
                        <div className="mt-0.5 text-slate-200">{t.title}</div>
                      </button>
                    </li>
                  ))}
                </ul>
                {cur ? (
                  <article className="card space-y-3 p-5 text-xs">
                    <h2 className="text-sm font-semibold text-white">{cur.id} · {cur.title}</h2>
                    <p className="text-slate-300">{cur.security_objective}</p>
                    <div className="flex flex-wrap gap-1">
                      {[...cur.owasp, ...cur.cwe].map((x) => <Pill key={x} tone="info">{x}</Pill>)}
                      <Pill>{label(cur.review_method)}</Pill>
                    </div>
                    <Section title="Expected secure behaviour" items={cur.expected_secure_behavior} />
                    <Section title="Evidence requirements" items={cur.evidence_requirements} />
                    <div className="space-y-1">
                      {cur.limitations.map((l) => (
                        <div key={l} className="flex items-start gap-2 text-slate-300"><KindBadge kind="limitation" /> {l}</div>
                      ))}
                    </div>
                    <section className="space-y-2 border-t border-slate-800 pt-3">
                      <h3 className="font-semibold text-white">Reviewed knowledge citations</h3>
                      <Guard load={refs} empty={(d) => d.length === 0} emptyTitle="No approved references"
                        emptyHint="Approve documents and relationships in the Knowledge Hub to ground this objective.">
                        {(rs) => (
                          <ul className="space-y-2">
                            {rs.map((r, i) => (
                              <li key={i} className="rounded-lg border border-slate-800 bg-slate-950/60 p-2.5">
                                <div className="flex flex-wrap items-center gap-2">
                                  <Pill tone="info">{r.method}</Pill>
                                  <span className="font-medium text-slate-100">{r.document_title}</span>
                                  <span className="text-slate-400">{r.locator}</span>
                                </div>
                                <blockquote className="mt-1 border-l-2 border-violet-400/50 pl-2 text-slate-300">{r.quote}</blockquote>
                                <div className="mt-1 font-mono text-[10px] text-slate-500" title="byte integrity only">
                                  via {r.via} · chunk sha256:{r.citation.chunk_sha256.slice(0, 12)}…
                                </div>
                              </li>
                            ))}
                          </ul>
                        )}
                      </Guard>
                    </section>
                  </article>
                ) : (
                  <div className="card p-6 text-center text-xs text-slate-400">Select a test case to see its objective and citations.</div>
                )}
              </div>
            </div>
          );
        }}
      </Guard>
    </div>
  );
};

const Section: React.FC<{ title: string; items: string[] }> = ({ title, items }) => (
  <div>
    <h3 className="font-semibold text-white">{title}</h3>
    <ul className="mt-1 list-disc space-y-0.5 pl-4 text-slate-300">
      {items.map((i) => <li key={i}>{i}</li>)}
    </ul>
  </div>
);
