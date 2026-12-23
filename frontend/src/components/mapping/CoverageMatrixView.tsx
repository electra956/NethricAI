import React from "react";
import type { CoverageMatrixData, CoverageStateName } from "../../types.ts";
import { RatioText, STATE_STYLE, StateBadge, label } from "./ui.tsx";

interface Props {
  matrix: CoverageMatrixData;
  onSelectFeature: (id: string) => void;
}

export const CoverageMatrixView: React.FC<Props> = ({ matrix, onSelectFeature }) => {
  const s = matrix.summary;
  const states = Object.keys(STATE_STYLE) as CoverageStateName[];
  return (
    <div className="space-y-4">
      <div className="card p-4">
        <div className="flex flex-wrap items-end gap-6 text-xs">
          <div>
            <div className="text-[10px] uppercase tracking-wide text-slate-500">Coverage</div>
            <div className="text-lg font-semibold text-white">
              <RatioText r={s.coverage} />
            </div>
          </div>
          <div>
            <div className="text-[10px] uppercase tracking-wide text-slate-500">Pass rate</div>
            <div className="text-lg font-semibold text-white">
              <RatioText r={s.pass_rate} />
            </div>
          </div>
          <div className="text-slate-400">
            {s.total} mapped pairs · {s.in_scope} in scope · {s.conclusive} conclusive · {s.open} open
          </div>
          <div className="ml-auto text-[10px] text-slate-500">catalog v{matrix.catalog_version}</div>
        </div>
        <div className="mt-3 flex flex-wrap gap-1.5">
          {states.map((st) => (
            <span key={st} className="flex items-center gap-1 text-[11px] text-slate-400">
              <StateBadge state={st} /> {s.by_state[st] ?? 0}
            </span>
          ))}
        </div>
        {s.definitions && (
          <div className="mt-2 text-[10px] text-slate-500">
            coverage = {s.definitions.coverage}; pass rate = {s.definitions.pass_rate}
          </div>
        )}
      </div>

      <div className="card overflow-x-auto p-4">
        <h3 className="mb-2 text-xs font-semibold text-slate-200">By objective area</h3>
        <table className="w-full text-left text-[11px]">
          <thead className="text-slate-500">
            <tr>
              <th className="py-1">Area</th>
              <th>Pairs</th>
              <th>Coverage</th>
              <th>Pass rate</th>
              <th>Open</th>
            </tr>
          </thead>
          <tbody className="text-slate-300">
            {Object.entries(matrix.by_objective_area).map(([area, a]) => (
              <tr key={area} className="border-t border-slate-800">
                <td className="py-1">{label(area)}</td>
                <td>{a.total}</td>
                <td><RatioText r={a.coverage} /></td>
                <td><RatioText r={a.pass_rate} /></td>
                <td>{a.open}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="card overflow-x-auto p-4">
        <h3 className="mb-2 text-xs font-semibold text-slate-200">Feature × test case</h3>
        <table className="w-full text-left text-[11px]">
          <thead className="text-slate-500">
            <tr>
              <th className="py-1">Feature</th>
              <th>Rollup</th>
              <th>Coverage</th>
              <th>Test cases</th>
            </tr>
          </thead>
          <tbody>
            {matrix.features.map((f) => (
              <tr key={f.id} className="border-t border-slate-800 align-top">
                <td className="py-1.5 pr-2">
                  <button type="button" className="text-left text-cyan-300 hover:underline" onClick={() => onSelectFeature(f.id)}>
                    {f.label}
                  </button>
                  <div className="text-[10px] text-slate-500">{f.category}</div>
                </td>
                <td className="pr-2"><StateBadge state={f.coverage_state} /></td>
                <td className="pr-2 text-slate-300"><RatioText r={f.summary.coverage} /></td>
                <td className="flex flex-wrap gap-1 py-1.5">
                  {f.items.length === 0 && <span className="text-slate-600">none mapped</span>}
                  {f.items.map((i) => (
                    <span key={i.test_case_id} title={`${i.title}${i.stale_reason ? ` — ${i.stale_reason}` : ""}`}>
                      <span className={`rounded border px-1 py-0.5 text-[10px] ${STATE_STYLE[i.effective_state]}`}>
                        {i.test_case_id}
                      </span>
                    </span>
                  ))}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};
