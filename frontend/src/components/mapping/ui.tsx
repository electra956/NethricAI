import React from "react";
import type { Basis, CoverageStateName, Ratio } from "../../types.ts";

export const STATE_STYLE: Record<CoverageStateName, string> = {
  not_assessed: "border-slate-600 bg-slate-800/70 text-slate-300",
  planned: "border-sky-500/40 bg-sky-500/10 text-sky-300",
  pending_approval: "border-amber-500/40 bg-amber-500/10 text-amber-300",
  in_progress: "border-cyan-500/40 bg-cyan-500/10 text-cyan-300",
  passed: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
  failed: "border-rose-500/50 bg-rose-500/15 text-rose-300",
  blocked: "border-orange-500/40 bg-orange-500/10 text-orange-300",
  not_applicable: "border-slate-700 bg-slate-900 text-slate-500",
  inconclusive: "border-fuchsia-500/40 bg-fuchsia-500/10 text-fuchsia-300",
};

// UI hint only: the backend enforces transitions, approvals and evidence rules.
export const NEXT_STATES: Record<CoverageStateName, CoverageStateName[]> = {
  not_assessed: ["planned", "not_applicable", "blocked"],
  planned: ["pending_approval", "in_progress", "blocked", "not_applicable", "not_assessed"],
  pending_approval: ["in_progress", "blocked", "planned"],
  in_progress: ["passed", "failed", "inconclusive", "blocked"],
  blocked: ["planned", "not_assessed"],
  inconclusive: ["planned", "in_progress"],
  passed: ["in_progress"],
  failed: ["in_progress"],
  not_applicable: ["not_assessed"],
};

export const label = (s: string) => s.replace(/_/g, " ");

export const StateBadge: React.FC<{ state: CoverageStateName; title?: string }> = ({
  state,
  title,
}) => (
  <span
    title={title}
    className={`inline-flex items-center whitespace-nowrap rounded-md border px-1.5 py-0.5 text-[10px] font-medium ${STATE_STYLE[state]}`}
  >
    {label(state)}
  </span>
);

const BASIS_STYLE: Record<Basis, string> = {
  observed: "border-emerald-500/40 text-emerald-300",
  inferred: "border-amber-500/40 border-dashed text-amber-300",
  analyst: "border-violet-500/50 text-violet-300",
};

export const BasisBadge: React.FC<{ basis: Basis; title?: string | null }> = ({
  basis,
  title,
}) => (
  <span
    title={title ?? (basis === "inferred" ? "Hypothesis inferred from observations; needs verification" : undefined)}
    className={`inline-flex items-center rounded border px-1 py-0 text-[9px] uppercase tracking-wide ${BASIS_STYLE[basis]}`}
  >
    {/* Phase 10.6: inferred features are hypotheses until an analyst verifies them. */}
    {basis === "inferred" ? "inferred · hypothesis" : basis}
  </span>
);

export const RatioText: React.FC<{ r: Ratio; percent?: boolean }> = ({ r, percent = true }) => (
  <span title={`${r.numerator} / ${r.denominator}`}>
    {r.value === null ? "n/a" : percent ? `${Math.round(r.value * 1000) / 10}%` : r.value}
    <span className="ml-1 text-slate-500">
      ({r.numerator}/{r.denominator})
    </span>
  </span>
);
