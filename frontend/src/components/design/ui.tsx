/**
 * Phase 10.6 design primitives shared by every workspace. Status always pairs colour with
 * an icon and a text label, so colour is never the only signal (WCAG 1.4.1).
 */
import React, { useEffect } from "react";
import { X } from "lucide-react";
import { StatusIcon } from "../workflow/AgentNode.tsx";
import { MATURITY_META, STATUS_META, TONE_HEX, type AgentStatus, type Maturity, type Tone } from "../workflow/model.ts";

export const Chip: React.FC<{ tone: Tone; children: React.ReactNode; title?: string; className?: string }> = ({
  tone,
  children,
  title,
  className = "",
}) => (
  <span
    title={title}
    className={`inline-flex items-center gap-1 whitespace-nowrap rounded-md border px-1.5 py-0.5 text-[10px] font-medium ${className}`}
    style={{ color: TONE_HEX[tone], borderColor: `${TONE_HEX[tone]}66`, background: `${TONE_HEX[tone]}14` }}
  >
    {children}
  </span>
);

export const StatusBadge: React.FC<{ status: AgentStatus; text?: string }> = ({ status, text }) => (
  <Chip tone={STATUS_META[status].tone}>
    <StatusIcon status={status} className="h-3 w-3" /> {text ?? STATUS_META[status].label}
  </Chip>
);

export const MaturityBadge: React.FC<{ maturity: Maturity; title?: string }> = ({ maturity, title }) => (
  <Chip tone={MATURITY_META[maturity].tone} title={title}>
    {MATURITY_META[maturity].label}
  </Chip>
);

export interface TabDef<T extends string> {
  id: T;
  label: string;
  icon?: React.ReactNode;
  badge?: React.ReactNode;
}

export function Tabs<T extends string>({
  tabs,
  value,
  onChange,
  label,
}: {
  tabs: ReadonlyArray<TabDef<T>>;
  value: T;
  onChange: (t: T) => void;
  label: string;
}) {
  return (
    <div role="tablist" aria-label={label} className="flex flex-wrap gap-1 border-b border-slate-800">
      {tabs.map((t) => (
        <button
          key={t.id}
          type="button"
          role="tab"
          aria-selected={value === t.id}
          onClick={() => onChange(t.id)}
          className={`-mb-px flex items-center gap-1.5 border-b-2 px-3 py-2 text-[13px] font-medium transition ${
            value === t.id ? "border-cyan-400 text-white" : "border-transparent text-slate-400 hover:text-slate-100"
          }`}
        >
          {t.icon}
          {t.label}
          {t.badge}
        </button>
      ))}
    </div>
  );
}

export const Drawer: React.FC<{ open: boolean; title: string; onClose: () => void; children: React.ReactNode }> = ({
  open,
  title,
  onClose,
  children,
}) => {
  useEffect(() => {
    if (!open) return;
    const h = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", h);
    return () => window.removeEventListener("keydown", h);
  }, [open, onClose]);
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-40 flex justify-end" role="dialog" aria-modal="true" aria-label={title}>
      <button type="button" className="absolute inset-0 bg-black/50" aria-label="Close" onClick={onClose} />
      <div className="relative flex h-full w-full max-w-md flex-col border-l border-slate-800 bg-slate-900 shadow-2xl">
        <div className="flex items-center justify-between border-b border-slate-800 px-4 py-3">
          <h2 className="text-sm font-semibold text-white">{title}</h2>
          <button type="button" onClick={onClose} className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-white" aria-label="Close panel">
            <X className="h-4 w-4" />
          </button>
        </div>
        <div className="min-h-0 flex-1 overflow-y-auto p-4">{children}</div>
      </div>
    </div>
  );
};

export const Card: React.FC<{ title?: React.ReactNode; actions?: React.ReactNode; className?: string; children: React.ReactNode }> = ({
  title,
  actions,
  className = "",
  children,
}) => (
  <section className={`card p-3.5 ${className}`}>
    {(title || actions) && (
      <div className="mb-2.5 flex items-center justify-between gap-2">
        {title && <h2 className="text-[11px] font-semibold uppercase tracking-[0.12em] text-slate-400">{title}</h2>}
        {actions}
      </div>
    )}
    {children}
  </section>
);

export const Kpi: React.FC<{ label: string; value: React.ReactNode; hint?: string; tone?: Tone }> = ({ label, value, hint, tone }) => (
  <div className="rounded-lg border border-slate-800 bg-slate-950/40 px-3 py-2" title={hint}>
    <div className="text-[10px] font-medium uppercase tracking-wider text-slate-400">{label}</div>
    <div className="mt-0.5 text-lg font-semibold tabular-nums" style={tone ? { color: TONE_HEX[tone] } : { color: "#F1F5F9" }}>
      {value}
    </div>
  </div>
);
