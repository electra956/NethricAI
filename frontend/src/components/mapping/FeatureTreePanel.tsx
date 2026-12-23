import React, { useState } from "react";
import { ChevronDown, ChevronRight } from "lucide-react";
import type { FeatureTree } from "../../types.ts";
import { BasisBadge, StateBadge } from "./ui.tsx";

interface Props {
  tree: FeatureTree;
  selectedId: string | null;
  onSelect: (id: string) => void;
}

export const FeatureTreePanel: React.FC<Props> = ({ tree, selectedId, onSelect }) => {
  const [collapsed, setCollapsed] = useState<Record<string, boolean>>({});
  return (
    <div className="card p-3 text-xs">
      <div className="mb-2 px-1 text-[11px] font-semibold uppercase tracking-wide text-slate-400">
        Feature tree
      </div>
      {tree.categories.length === 0 && (
        <p className="px-1 text-slate-500">
          No mapped features yet. Import inventory or map the application in the browser workspace.
        </p>
      )}
      <ul className="space-y-1">
        {tree.categories.map((cat) => {
          const closed = collapsed[cat.category];
          return (
            <li key={cat.category}>
              <button
                type="button"
                className="flex w-full items-center gap-1 rounded px-1 py-1 text-left font-semibold text-slate-200 hover:bg-slate-800/60"
                onClick={() => setCollapsed((c) => ({ ...c, [cat.category]: !closed }))}
              >
                {closed ? <ChevronRight className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
                {cat.category}
                <span className="ml-auto text-[10px] font-normal text-slate-500">
                  {cat.features.length}
                </span>
              </button>
              {!closed && (
                <ul className="ml-4 space-y-0.5 border-l border-slate-800 pl-2">
                  {cat.features.map((f) => (
                    <li key={f.id}>
                      <button
                        type="button"
                        onClick={() => onSelect(f.id)}
                        className={`flex w-full flex-col rounded px-2 py-1.5 text-left transition ${
                          f.id === selectedId
                            ? "bg-cyan-500/10 ring-1 ring-cyan-500/40"
                            : "hover:bg-slate-800/60"
                        }`}
                      >
                        <span className="flex items-center gap-1.5">
                          <span className="font-medium text-slate-100">{f.label}</span>
                          <BasisBadge basis={f.basis} />
                          <span className="ml-auto">
                            <StateBadge state={f.coverage_state} />
                          </span>
                        </span>
                        <span className="mt-0.5 text-[10px] text-slate-500">
                          {f.counts.endpoints} endpoints · {f.counts.pages} pages · {f.counts.forms} forms
                          · {f.counts.roles} roles · {f.coverage.total} tests
                        </span>
                      </button>
                    </li>
                  ))}
                </ul>
              )}
            </li>
          );
        })}
      </ul>
    </div>
  );
};
