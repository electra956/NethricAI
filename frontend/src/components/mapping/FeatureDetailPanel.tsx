import React, { useState } from "react";
import { apiFetch, ApiError } from "../../api.ts";
import type { CoverageItemData, CoverageStateName, FeatureDetail } from "../../types.ts";
import { BasisBadge, NEXT_STATES, RatioText, StateBadge, label } from "./ui.tsx";

interface Props {
  basePath: string; // /api/v1/projects/{pid}/engagements/{eid}
  detail: FeatureDetail;
  featureTypes: string[];
  onChanged: () => void;
}

const Section: React.FC<{ title: string; count?: number; children: React.ReactNode }> = ({
  title,
  count,
  children,
}) => (
  <div>
    <div className="mb-1 text-[10px] font-semibold uppercase tracking-wide text-slate-500">
      {title}
      {count !== undefined && <span className="ml-1 text-slate-600">({count})</span>}
    </div>
    {children}
  </div>
);

const CoverageRow: React.FC<{
  basePath: string;
  featureId: string;
  item: CoverageItemData;
  evidenceIds: string[];
  onChanged: () => void;
}> = ({ basePath, featureId, item, evidenceIds, onChanged }) => {
  const [next, setNext] = useState<CoverageStateName | "">("");
  const [reason, setReason] = useState("");
  const [evidence, setEvidence] = useState<string[]>([]);
  const [error, setError] = useState<string | null>(null);
  const needsEvidence = next === "passed" || next === "failed";

  const submit = async () => {
    if (!next) return;
    setError(null);
    try {
      await apiFetch(`${basePath}/coverage/${featureId}/${item.test_case_id}`, {
        method: "POST",
        body: JSON.stringify({ state: next, reason: reason || null, evidence_ids: evidence }),
      });
      setNext("");
      setReason("");
      setEvidence([]);
      onChanged();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Update failed");
    }
  };

  return (
    <div className="rounded-lg border border-slate-800 bg-slate-950/50 p-2">
      <div className="flex items-start gap-2">
        <div className="min-w-0 flex-1">
          <div className="text-[11px] font-medium text-slate-200">
            <span className="text-slate-500">{item.test_case_id}@{item.test_case_version}</span>{" "}
            {item.title}
          </div>
          <div className="mt-0.5 text-[10px] text-slate-500">
            {label(item.review_method)} · approval: {label(item.approval_requirement)}
            {item.applicability === "conditional" && (
              <span className="ml-1 text-amber-400" title={item.unmet_prerequisites.join("; ")}>
                · conditional: {item.unmet_prerequisites.join("; ")}
              </span>
            )}
          </div>
          {item.stale_reason && (
            <div className="mt-0.5 text-[10px] text-fuchsia-300">⚠ {item.stale_reason}</div>
          )}
          {item.references && item.references.length > 0 && (
            <ul className="mt-1 space-y-0.5 border-l border-cyan-500/30 pl-2">
              {item.references.map((r) => (
                <li key={r.document_title + r.locator} className="text-[10px] text-slate-400" title={r.quote}>
                  <span className={r.method === "graph" ? "text-cyan-300" : "text-slate-300"}>
                    {r.method === "graph" ? "◆" : "◇"}
                  </span>{" "}
                  {r.document_title} — {r.locator}
                  <span className="text-slate-600"> ({r.via})</span>
                </li>
              ))}
            </ul>
          )}
        </div>
        <StateBadge
          state={item.effective_state}
          title={item.state !== item.effective_state ? `stored: ${item.state}` : undefined}
        />
      </div>
      <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
        <select
          className="input !w-auto !py-1 text-[11px]"
          value={next}
          onChange={(e) => setNext(e.target.value as CoverageStateName | "")}
        >
          <option value="">set state…</option>
          {NEXT_STATES[item.state].map((s) => (
            <option key={s} value={s}>
              {label(s)}
            </option>
          ))}
        </select>
        {next && (
          <>
            <input
              className="input !w-48 !py-1 text-[11px]"
              placeholder="reason (required for results)"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
            />
            {needsEvidence && (
              <select
                multiple
                className="input !w-56 !py-1 text-[10px]"
                value={evidence}
                onChange={(e) => setEvidence(Array.from(e.target.selectedOptions).map((o) => o.value))}
              >
                {evidenceIds.map((id) => (
                  <option key={id} value={id}>
                    {id}
                  </option>
                ))}
              </select>
            )}
            <button type="button" className="btn-secondary !py-1 text-[11px]" onClick={submit}>
              Save
            </button>
          </>
        )}
      </div>
      {error && <div className="mt-1 text-[10px] text-rose-400">{error}</div>}
    </div>
  );
};

export const FeatureDetailPanel: React.FC<Props> = ({ basePath, detail, featureTypes, onChanged }) => {
  const [ftype, setFtype] = useState(detail.feature_type);
  const [name, setName] = useState(detail.label);
  const [reason, setReason] = useState("");
  const [msg, setMsg] = useState<string | null>(null);

  const correct = async (kind: string, value: string) => {
    setMsg(null);
    try {
      await apiFetch(`${basePath}/mapping/corrections`, {
        method: "POST",
        body: JSON.stringify({ kind, target_id: detail.id, value, reason }),
      });
      setReason("");
      setMsg("Correction recorded (audited).");
      onChanged();
    } catch (e) {
      setMsg(e instanceof ApiError ? e.message : "Correction failed");
    }
  };

  return (
    <div className="card space-y-4 p-4 text-xs">
      <div>
        <div className="flex items-center gap-2">
          <h3 className="text-sm font-semibold text-white">{detail.label}</h3>
          <BasisBadge basis={detail.basis} />
          <span className="ml-auto">
            <StateBadge state={detail.coverage_state} />
          </span>
        </div>
        <div className="mt-1 text-[11px] text-slate-400">
          {detail.category} · {label(detail.feature_type)} · coverage{" "}
          <RatioText r={detail.coverage.coverage} /> · pass rate <RatioText r={detail.coverage.pass_rate} />
        </div>
      </div>

      <Section title="Observed endpoints" count={detail.endpoints.length}>
        <ul className="space-y-0.5">
          {detail.endpoints.map((e) => (
            <li key={e.id} className="flex items-center gap-1.5 font-mono text-[11px] text-slate-200">
              {e.label} <BasisBadge basis={e.basis} title={e.rationale} />
              {e.link_basis && e.link_basis !== "observed" && (
                <span className="text-[9px] text-slate-500">link: {e.link_basis}</span>
              )}
            </li>
          ))}
        </ul>
        <div className="mt-1 flex flex-wrap gap-1">
          {detail.methods.map((m) => (
            <span key={m.id} className="rounded bg-indigo-500/10 px-1.5 py-0.5 font-mono text-[10px] text-indigo-200">
              {m.label}
              {Array.isArray(m.attributes.statuses) && ` [${(m.attributes.statuses as string[]).join(",")}]`}
            </span>
          ))}
        </div>
      </Section>

      <div className="grid gap-3 sm:grid-cols-2">
        <Section title="Roles observed" count={detail.roles.length}>
          {detail.roles.length === 0 ? (
            <span className="text-slate-500">none observed</span>
          ) : (
            detail.roles.map((r) => (
              <span key={r.id} className="mr-1 rounded bg-emerald-500/10 px-1.5 py-0.5 text-[10px] text-emerald-200">
                {r.label}
              </span>
            ))
          )}
        </Section>
        <Section title="Authentication requirements" count={detail.auth_requirements.length}>
          {detail.auth_requirements.length === 0 && <span className="text-slate-500">unknown</span>}
          {detail.auth_requirements.map((a) => (
            <div key={a.endpoint_id} className="flex items-center gap-1.5 text-[11px]">
              <span className="font-mono text-slate-300">{a.endpoint}</span> → {label(a.requirement)}
              <BasisBadge basis={a.basis} title={a.rationale} />
            </div>
          ))}
        </Section>
      </div>

      {(detail.forms.length > 0 || detail.workflows.length > 0) && (
        <div className="grid gap-3 sm:grid-cols-2">
          <Section title="Forms (schema only)" count={detail.forms.length}>
            {detail.forms.map((f) => (
              <div key={f.id} className="text-[11px] text-slate-300">{f.label}</div>
            ))}
            <div className="mt-1 text-[10px] text-slate-500">
              fields: {detail.fields.map((f) => `${f.label}:${String(f.attributes.type)}`).join(", ")}
            </div>
          </Section>
          <Section title="Workflows" count={detail.workflows.length}>
            {detail.workflows.map((w) => (
              <div key={w.id} className="text-[11px] text-slate-300">
                {w.label} <BasisBadge basis={w.basis} title={w.rationale} />
              </div>
            ))}
          </Section>
        </div>
      )}

      <Section title="Evidence" count={detail.evidence_ids.length}>
        <div className="max-h-20 overflow-y-auto font-mono text-[10px] text-slate-400">
          {detail.evidence_ids.join("  ")}
        </div>
        <div className="mt-1 text-[10px] text-slate-500">
          SHA-256 verifies byte integrity only, not correctness or exploitability.
        </div>
      </Section>

      <Section title="Security test cases & coverage" count={detail.test_cases.length}>
        {detail.test_cases.length === 0 && (
          <p className="text-slate-500">No catalog objective maps to this feature type.</p>
        )}
        <div className="space-y-1.5">
          {detail.test_cases.map((t) => (
            <CoverageRow
              key={t.test_case_id}
              basePath={basePath}
              featureId={detail.id}
              item={t}
              evidenceIds={detail.evidence_ids}
              onChanged={onChanged}
            />
          ))}
        </div>
        <p className="mt-1 text-[10px] text-slate-500">
          Review objectives only. Results need a reason and verified evidence; unknown is never
          counted as passed.
        </p>
      </Section>

      <Section title="Correct classification (analysts)">
        <div className="flex flex-wrap items-center gap-1.5">
          <input
            className="input !w-64 !py-1 text-[11px]"
            placeholder="reason (required, audited)"
            value={reason}
            onChange={(e) => setReason(e.target.value)}
          />
          <select className="input !w-auto !py-1 text-[11px]" value={ftype} onChange={(e) => setFtype(e.target.value)}>
            {featureTypes.map((t) => (
              <option key={t} value={t}>
                {label(t)}
              </option>
            ))}
          </select>
          <button
            type="button"
            className="btn-secondary !py-1 text-[11px]"
            disabled={reason.length < 3 || ftype === detail.feature_type}
            onClick={() => correct("set_feature_type", ftype)}
          >
            Set type
          </button>
          <input className="input !w-40 !py-1 text-[11px]" value={name} onChange={(e) => setName(e.target.value)} />
          <button
            type="button"
            className="btn-secondary !py-1 text-[11px]"
            disabled={reason.length < 3 || !name.trim() || name === detail.label}
            onClick={() => correct("rename_feature", name.trim())}
          >
            Rename
          </button>
        </div>
        {msg && <div className="mt-1 text-[10px] text-slate-400">{msg}</div>}
      </Section>
    </div>
  );
};
