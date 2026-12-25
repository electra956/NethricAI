import React, { useEffect, useMemo, useState } from "react";
import { apiFetch } from "../../api.ts";
import type { Engagement, ModelConfig, Project, RegistryEntry } from "../../types.ts";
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
export const AgentRegistry: React.FC<{ project: Project | null; engagement: Engagement | null; isAdmin?: boolean }> = ({
  project,
  engagement,
  isAdmin = false,
}) => {
  const base = project && engagement ? `/api/v1/projects/${project.id}/engagements/${engagement.id}/workflow` : null;
  const src = useWorkflowSource(base, false);
  const [defs, setDefs] = useState<Record<string, RegistryEntry>>({});
  // Phase 11.1: per-agent model assignment (specialists only).
  const [models, setModels] = useState<Record<string, AgentModel>>({});
  const [configs, setConfigs] = useState<ModelConfig[]>([]);
  const [modelErr, setModelErr] = useState<string | null>(null);
  const [savingAgent, setSavingAgent] = useState<string | null>(null);

  useEffect(() => {
    if (!project) return;
    Promise.all([
      apiFetch<AgentModel[]>(`/api/v1/projects/${project.id}/agents/models`),
      apiFetch<ModelConfig[]>(`/api/v1/projects/${project.id}/models`).catch(() => [] as ModelConfig[]),
    ])
      .then(([rows, cfgs]) => {
        setModels(Object.fromEntries(rows.map((r) => [r.agent_id, r])));
        setConfigs(cfgs);
      })
      .catch((e) => setModelErr(errMsg(e)));
  }, [project]);

  const assign = async (agentId: string, value: string) => {
    if (!project) return;
    const body = value === "rules" || value === "inherit" ? { mode: value } : { mode: "explicit", config_id: value };
    setSavingAgent(agentId);
    setModelErr(null);
    try {
      const row = await apiFetch<AgentModel>(`/api/v1/projects/${project.id}/agents/${agentId}/model`, {
        method: "PUT",
        body: JSON.stringify(body),
      });
      setModels((m) => ({ ...m, [agentId]: row }));
    } catch (e) {
      setModelErr(errMsg(e));
    } finally {
      setSavingAgent(null);
    }
  };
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
        Agents run fixed rules unless an administrator assigns a model to a specialist below.
      </p>
      {regErr && <p className="text-xs text-amber-300">Agent definitions unavailable: {regErr}</p>}
      {modelErr && <p className="text-xs text-rose-300" role="alert">Model assignment: {modelErr}</p>}
      <p className="text-[11px] text-slate-500">
        Specialist agents can use a model (Phase 11.1). A model only proposes candidates; the independent verifier
        re-checks every claim against stored evidence, and only a human reviewer confirms findings.
        {isAdmin ? " Choose a model per agent below." : " An administrator assigns models."}
      </p>
      {groups.map(([title, list]) => (
        <Card key={title} title={`${title} (${list.length})`} className="!p-0">
          <div className="overflow-x-auto">
            <table className="w-full min-w-[70rem] table-fixed text-left text-[12px]">
              <thead className="border-b border-slate-800 text-[10px] uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="w-[12.5rem] px-3 py-2">Agent</th>
                  <th className="w-[8.5rem] px-3 py-2">Implementation</th>
                  <th className="w-[8.5rem] px-3 py-2">Model</th>
                  <th className="w-[9.5rem] px-3 py-2">Prompts</th>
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
                      <td className="px-3 py-2 text-[11px] text-slate-300" onClick={(e) => models[n.id] && e.stopPropagation()}>
                        {models[n.id] ? (
                          <ModelCell row={models[n.id]} configs={configs} isAdmin={isAdmin} saving={savingAgent === n.id}
                            onChange={(v) => void assign(n.id, v)} />
                        ) : usesModel(n) ? n.model : <span className="whitespace-nowrap text-slate-400">Rules · no model</span>}
                      </td>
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

/** Phase 11.1 agent model row from GET /agents/models. */
export interface AgentModel {
  agent_id: string;
  name: string;
  mode: "rules" | "inherit" | "explicit";
  state: "rule_based" | "connected" | "configured_untested" | "unavailable";
  llm_enabled: boolean;
  usable: boolean;
  reason: string;
  config: { id: string; display_name: string; provider: string; model_name: string } | null;
  usage: { calls: number; prompt_tokens: number; completion_tokens: number };
}

const STATE_META: Record<AgentModel["state"], { label: string; tone: "gray" | "green" | "blue" | "red" }> = {
  rule_based: { label: "Rule-based", tone: "gray" },
  connected: { label: "LLM · connected", tone: "green" },
  configured_untested: { label: "LLM · untested", tone: "blue" },
  unavailable: { label: "LLM · unavailable", tone: "red" },
};

const ModelCell: React.FC<{
  row: AgentModel;
  configs: ModelConfig[];
  isAdmin: boolean;
  saving: boolean;
  onChange: (value: string) => void;
}> = ({ row, configs, isAdmin, saving, onChange }) => {
  const meta = STATE_META[row.state];
  const value = row.mode === "explicit" ? row.config?.id ?? "rules" : row.mode;
  const tokens = row.usage.prompt_tokens + row.usage.completion_tokens;
  return (
    <div className="space-y-1">
      <Chip tone={meta.tone} title={row.reason}>{meta.label}</Chip>
      {row.config && <div className="truncate font-mono text-[10px] text-slate-400" title={row.reason}>{row.config.provider}/{row.config.model_name}</div>}
      {row.usage.calls > 0 && <div className="text-[10px] text-slate-500">{row.usage.calls} calls · {tokens.toLocaleString()} tok</div>}
      {isAdmin && (
        <select className="w-full rounded border border-slate-700 bg-slate-950 px-1 py-0.5 text-[10px] text-slate-200" value={value}
          disabled={saving} onChange={(e) => onChange(e.target.value)} aria-label={`Model for ${row.name}`}>
          <option value="rules">Rules only</option>
          <option value="inherit">Project default</option>
          {configs.map((c) => <option key={c.id} value={c.id}>{c.display_name}</option>)}
        </select>
      )}
    </div>
  );
};
