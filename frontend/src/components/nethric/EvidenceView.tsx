import React, { useState } from "react";
import { apiFetch } from "../../api.ts";
import type { Engagement, Project } from "../../types.ts";
import { Guard, KindBadge, NeedEngagement, PageHeader, Pill, Sha, When, useLoad } from "./kit.tsx";
import type { EvidenceItem } from "./types.ts";

export const EvidenceView: React.FC<{ project: Project | null; engagement: Engagement | null }> = ({
  project,
  engagement,
}) => {
  const base = project && engagement ? `/api/v1/projects/${project.id}/engagements/${engagement.id}` : null;
  const ev = useLoad<EvidenceItem[]>(
    () => (base ? apiFetch<EvidenceItem[]>(`${base}/evidence`) : Promise.resolve([])),
    [base],
  );
  const [open, setOpen] = useState<string | null>(null);
  if (!base) return <NeedEngagement />;

  return (
    <div className="space-y-5">
      <PageHeader
        title="Evidence"
        subtitle="Every artifact carries provenance (decision, task, capability, tool and version, sources), confidence and limitations. Artifact bytes are stored server-side and not rendered here."
      />
      <div className="rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2 text-[11px] text-slate-400">
        SHA-256 verifies the byte integrity of a stored artifact only. It does not establish that its
        content is correct, complete or exploitable.
      </div>
      <Guard load={ev} empty={(d) => d.length === 0} emptyTitle="No evidence recorded"
        emptyHint="Evidence is created only by approved capabilities: inventory imports, browser captures and review waves.">
        {(items) => (
          <ul className="space-y-2">
            {items.map((e) => (
              <li key={e.id} className="card p-4 text-xs">
                <button
                  type="button"
                  className="flex w-full flex-wrap items-center justify-between gap-2 text-left"
                  onClick={() => setOpen(open === e.id ? null : e.id)}
                  aria-expanded={open === e.id}
                >
                  <span className="flex min-w-0 items-center gap-2">
                    <KindBadge kind="observation" text="Evidence" />
                    <span className="truncate text-slate-100">{e.summary}</span>
                  </span>
                  <span className="flex items-center gap-2">
                    <Pill tone="info">{e.provenance.capability_id}</Pill>
                    <Sha value={e.artifact.sha256} />
                  </span>
                </button>
                {open === e.id && (
                  <dl className="mt-3 grid gap-x-6 gap-y-1.5 border-t border-slate-800 pt-3 sm:grid-cols-[10rem_1fr]">
                    <dt className="text-slate-500">Evidence id</dt>
                    <dd className="font-mono text-slate-300">{e.id}</dd>
                    <dt className="text-slate-500">Artifact</dt>
                    <dd className="text-slate-300">
                      {e.artifact.media_type} · {e.artifact.size_bytes} bytes ·{" "}
                      <span className="break-all font-mono">sha256:{e.artifact.sha256}</span>
                    </dd>
                    <dt className="text-slate-500">Decision / task</dt>
                    <dd className="font-mono text-slate-300">
                      {e.provenance.decision_id} / {e.provenance.task_id}
                    </dd>
                    <dt className="text-slate-500">Tool</dt>
                    <dd className="text-slate-300">
                      {e.provenance.tool_name} {e.provenance.tool_version}
                    </dd>
                    <dt className="text-slate-500">Sources</dt>
                    <dd className="space-y-0.5 text-slate-300">
                      {e.provenance.sources.map((s, i) => (
                        <div key={i} className="break-all">
                          <Pill>{s.kind}</Pill> <span className="font-mono">{s.uri}</span>
                        </div>
                      ))}
                    </dd>
                    <dt className="text-slate-500">Collected</dt>
                    <dd>
                      <When at={e.provenance.collected_at} /> · confidence {e.confidence}
                    </dd>
                    <dt className="text-slate-500">Limitations</dt>
                    <dd className="space-y-1">
                      {e.limitations.map((l) => (
                        <div key={l} className="flex items-start gap-2 text-slate-300">
                          <KindBadge kind="limitation" /> {l}
                        </div>
                      ))}
                    </dd>
                  </dl>
                )}
              </li>
            ))}
          </ul>
        )}
      </Guard>
    </div>
  );
};
