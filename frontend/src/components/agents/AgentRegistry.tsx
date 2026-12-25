import React, { useEffect, useMemo, useState } from "react";
import { apiFetch } from "../../api.ts";
import type { Engagement, Project, RegistryEntry } from "../../types.ts";
import { AgentIcon } from "../workflow/AgentNode.tsx";
import { Card, Chip, Drawer, MaturityBadge, StatusBadge } from "../design/ui.tsx";
import { NeedEngagement, errMsg } from "../nethric/kit.tsx";
import { statusText, type ArchNode } from "../workflow/model.ts";
import { useWorkflowSource } from "../workflow/useWorkflowSource.ts";
import { AgentDetail } from "./AgentDetail.tsx";
import { BRIEF_AGENTS, CAPABILITY_LABEL, capabilityOf, usesModel } from "./categories.ts";

/** Workflow node → reviewed agent definition in the registry (prompt/skill bindings). */
function agentDefFor(n: ArchNode): string | null {
  if (n.id === "orchestrator") return "orchestrator_agent";
  if (n.id === "recon") return "recon_agent";
  if (n.group === "specialist") return "evidence_reviewer_agent";
  return null;
}

interface AgentDef {
  system_prompts?: string[];
  skills?: string[];
  proposable_capabilities?: string[];
  can_approve?: boolean;
  can_execute_directly?: boolean;
  authority_source?: string;
}

/**
 * Agent registry (Phase 10.6): every registered workflow node with its implementation
 * status, capability state, model connection, prompt and skill bindings, permissions and
 * execution history. Read-only: the backend has no per-agent configuration endpoint, so
 * no per-agent controls are offered. Admins enable capabilities in Admin › Users & policy.
 */
export const AgentRegistry: React.FC<{ project: Project | null; engagement: Engagement | null }> = ({ project, engagement }) => {
  const base = project && engagement ? `/api/v1/projects/${project.id}/engagements/${engagement.id}/workflow` : null;
  const src = useWorkflowSource(base, false);
  const [defs, setDefs] = useState<Record<string, RegistryEntry>>({});
  const [regErr, setRegErr] = useState<string | null>(null);
  const [sel, setSel] = useState<string | null>(null);

  useEffect(() => {
    apiFetch<RegistryEntry[]>("/api/v1/registries/agent")
      .then((rows) => {
        // Latest reviewed version per agent definition.
        const out: Record<string, RegistryEntry> = {};
        for (const r of rows) if (r.status === "reviewed" && (!out[r.entry_id] || out[r.entry_id].version < r.version)) out[r.entry_id] = r;
        setDefs(out);
      })
      .catch((e) => setRegErr(errMsg(e)));
  }, []);

  const groups = useMemo(() => {
    const nodes = src.arch?.nodes ?? [];
    return [
      ["Pipeline", nodes.filter((n) => n.group === "pipeline" || n.group === "dispatch")],
      ["Specialist review agents", nodes.filter((n) => n.group === "specialist")],
      ["Supporting components", nodes.filter((n) => n.group === "support")],
    ] as Array<[string, ArchNode[]]>;
  }, [src.arch]);

  if (!base) return <NeedEngagement />;
  if (src.error) return <p className="text-sm text-rose-300" role="alert">{src.error}</p>;
  if (!src.arch || !src.state) return <p className="text-sm text-slate-400" role="status">Loading agent registry…</p>;
  const st = src.state;
  const selNode = src.arch.nodes.find((n) => n.id === sel) ?? null;

  return (
    <div className="space-y-3">
      <p className="text-[12px] text-slate-400">
        {src.arch.nodes.length} registered components · release {src.arch.release}. Agents propose actions only; the policy service authorizes and humans approve.
        No agent invokes a language model in this release.
      </p>
      {regErr && <p className="text-xs text-amber-300">Agent definitions unavailable: {regErr}</p>}
      {groups.map(([title, list]) => (
        <Card key={title} title={`${title} (${list.length})`} className="!p-0">
          <div className="overflow-x-auto">
            <table className="w-full min-w-[70rem] table-fixed text-left text-[12px]">
              <thead className="border-b border-slate-800 text-[10px] uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="w-[13.5rem] px-3 py-2">Agent</th>
                  <th className="w-[8.5rem] px-3 py-2">Implementation</th>
                  <th className="w-[6rem] px-3 py-2">Model</th>
                  <th className="w-[10.5rem] px-3 py-2">Prompts</th>
                  <th className="w-[9.5rem] px-3 py-2">SKILL.md</th>
                  <th className="w-[9.5rem] px-3 py-2">Tools · permissions</th>
                  <th className="w-[5rem] px-3 py-2">Runs</th>
                  <th className="px-3 py-2">Last result</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {list.map((n) => {
                  const rt = st.nodes[n.id];
                  const defId = agentDefFor(n);
                  const def = defId ? (defs[defId]?.metadata as AgentDef | undefined) : undefined;
                  const enabled = n.capabilities.length === 0 ? null : n.capabilities.every((c) => c.enabled);
                  const cap = capabilityOf(n);
                  return (
                    <tr key={n.id} className="cursor-pointer align-top hover:bg-slate-800/40" onClick={() => setSel(n.id)} data-testid={`registry-row-${n.id}`}>
                      <td className="px-3 py-2">
                        <div className="flex items-center gap-2">
                          <AgentIcon icon={n.icon} className="h-3.5 w-3.5 text-slate-300" />
                          <span className="font-medium text-white">{n.name}</span>
                        </div>
                        <div className="mt-0.5 line-clamp-2 text-[11px] text-slate-400">{n.responsibility}</div>
                      </td>
                      <td className="space-y-1 px-3 py-2">
                        <MaturityBadge maturity={n.maturity} title={n.maturity_note} />
                        {enabled !== null && <div><Chip tone={enabled ? "green" : "gray"}>{enabled ? "capability enabled" : "capability disabled"}</Chip></div>}
                        {n.group === "specialist" && <div><Chip tone={cap === "gaps_only" ? "amber" : "gray"}>{CAPABILITY_LABEL[cap]}</Chip></div>}
                      </td>
                      <td className="px-3 py-2 text-[11px] text-slate-300">{usesModel(n) ? n.model : <span className="whitespace-nowrap text-slate-400">Rules · no model</span>}</td>
                      <td className="break-all px-3 py-2 font-mono text-[10.5px] text-slate-300">{def?.system_prompts ? def.system_prompts.map((x) => <div key={x}>{x}</div>) : <span className="font-sans text-slate-500">Not bound</span>}</td>
                      <td className="break-all px-3 py-2 font-mono text-[10.5px] text-slate-300">{(def?.skills ?? n.skills).length ? (def?.skills ?? n.skills).map((x) => <div key={x}>{x}</div>) : <span className="font-sans text-slate-500">None</span>}</td>
                      <td className="px-3 py-2 text-[11px] text-slate-300">
                        <div className="break-all font-mono text-[10.5px]">{n.capabilities.length ? n.capabilities.map((c) => <div key={c.id}>{c.id}</div>) : "—"}</div>
                        {def && (
                          <div className="text-slate-500">
                            {def.can_approve ? "can approve" : "cannot approve"} · {def.can_execute_directly ? "executes directly" : "no direct execution"}
                          </div>
                        )}
                      </td>
                      <td className="px-3 py-2 tabular-nums text-slate-300">{rt?.events ?? 0}{rt && rt.errors > 0 && <span className="text-rose-300"> · {rt.errors} err</span>}</td>
                      <td className="truncate px-3 py-2" title={rt ? statusText(rt) : undefined}>{rt ? <StatusBadge status={rt.status} text={statusText(rt)} /> : null}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </Card>
      ))}

      <Card title="Brief agent names → registered agents">
        <ul className="grid gap-1.5 md:grid-cols-2">
          {BRIEF_AGENTS.map((b) => (
            <li key={b.name} className="rounded-md border border-slate-800 px-2.5 py-1.5 text-[12px]">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="font-medium text-slate-100">{b.name}</span>
                {b.categoryOnly && <Chip tone="amber">category, not a separate agent</Chip>}
                <span className="text-slate-500">→</span>
                {b.nodes.map((id) => (
                  <button key={id} type="button" className="text-cyan-300 hover:underline" onClick={() => setSel(id)}>
                    {src.arch?.nodes.find((n) => n.id === id)?.name ?? `${id} (missing)`}
                  </button>
                ))}
              </div>
              {b.note && <div className="mt-0.5 text-[11px] text-slate-400">{b.note}</div>}
            </li>
          ))}
        </ul>
      </Card>

      <Drawer open={Boolean(selNode)} title="Agent details" onClose={() => setSel(null)}>
        {selNode && <AgentDetail node={selNode} rt={st.nodes[selNode.id]} feed={st.feed} />}
      </Drawer>
    </div>
  );
};
