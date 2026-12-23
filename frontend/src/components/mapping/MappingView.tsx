import React, { useCallback, useEffect, useState } from "react";
import { Network, RefreshCw, Table2 } from "lucide-react";
import { apiFetch, ApiError } from "../../api.ts";
import type {
  AppGraph,
  CoverageMatrixData,
  Engagement,
  FeatureDetail,
  FeatureTree,
  Project,
} from "../../types.ts";
import { ApplicationGraphView } from "./ApplicationGraphView.tsx";
import { CoverageMatrixView } from "./CoverageMatrixView.tsx";
import { FeatureDetailPanel } from "./FeatureDetailPanel.tsx";
import { FeatureTreePanel } from "./FeatureTreePanel.tsx";
import { RatioText } from "./ui.tsx";

interface Props {
  project: Project;
  engagements: Engagement[];
}

export const MappingView: React.FC<Props> = ({ project, engagements }) => {
  const [engagementId, setEngagementId] = useState<string | null>(engagements[0]?.id ?? null);
  const [tab, setTab] = useState<"graph" | "coverage">("graph");
  const [graph, setGraph] = useState<AppGraph | null>(null);
  const [tree, setTree] = useState<FeatureTree | null>(null);
  const [matrix, setMatrix] = useState<CoverageMatrixData | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const [detail, setDetail] = useState<FeatureDetail | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!engagementId || !engagements.some((e) => e.id === engagementId)) {
      setEngagementId(engagements[0]?.id ?? null);
    }
  }, [engagements, engagementId]);

  const base = engagementId
    ? `/api/v1/projects/${project.id}/engagements/${engagementId}`
    : null;

  const load = useCallback(async () => {
    if (!base) return;
    setError(null);
    try {
      const [g, t, m] = await Promise.all([
        apiFetch<AppGraph>(`${base}/mapping/graph`),
        apiFetch<FeatureTree>(`${base}/mapping/features`),
        apiFetch<CoverageMatrixData>(`${base}/coverage`),
      ]);
      setGraph(g);
      setTree(t);
      setMatrix(m);
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Failed to load mapping");
    }
  }, [base]);

  const loadDetail = useCallback(async () => {
    if (!base || !selected) {
      setDetail(null);
      return;
    }
    try {
      setDetail(await apiFetch<FeatureDetail>(`${base}/mapping/features/${selected}`));
    } catch {
      setDetail(null);
    }
  }, [base, selected]);

  useEffect(() => {
    load();
  }, [load]);
  useEffect(() => {
    loadDetail();
  }, [loadDetail]);

  const refresh = () => {
    load();
    loadDetail();
  };

  if (engagements.length === 0) {
    return (
      <div className="card p-8 text-center text-sm text-slate-400">
        Create an assessment first; mapping is built from its approved observations.
      </div>
    );
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-3">
        <div>
          <h2 className="text-xl font-semibold text-white">Application Mapping &amp; Coverage</h2>
          <p className="text-sm text-slate-400">
            Observed facts, rule-based inferences and analyst corrections, with security review
            objectives per feature.
          </p>
        </div>
        <div className="ml-auto flex items-center gap-2">
          <select
            className="input !w-64"
            value={engagementId ?? ""}
            onChange={(e) => {
              setEngagementId(e.target.value);
              setSelected(null);
            }}
          >
            {engagements.map((e) => (
              <option key={e.id} value={e.id}>
                {e.name}
              </option>
            ))}
          </select>
          <button type="button" className={tab === "graph" ? "btn-primary" : "btn-secondary"} onClick={() => setTab("graph")}>
            <Network className="h-4 w-4" /> Graph
          </button>
          <button type="button" className={tab === "coverage" ? "btn-primary" : "btn-secondary"} onClick={() => setTab("coverage")}>
            <Table2 className="h-4 w-4" /> Coverage
          </button>
          <button type="button" className="btn-secondary" onClick={refresh}>
            <RefreshCw className="h-4 w-4" />
          </button>
        </div>
      </div>

      {error && <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-sm text-rose-300">{error}</div>}
      {tree && tree.warnings.length > 0 && (
        <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-200">
          {tree.warnings.map((w) => (
            <div key={w}>⚠ {w}</div>
          ))}
        </div>
      )}
      {tree && (
        <div className="text-xs text-slate-400">
          Overall coverage <RatioText r={tree.coverage.coverage} /> · pass rate{" "}
          <RatioText r={tree.coverage.pass_rate} /> · {tree.basis_note}
        </div>
      )}

      {tab === "graph" && tree && graph && (
        <div className="grid gap-4 xl:grid-cols-[280px_minmax(0,1fr)]">
          <FeatureTreePanel tree={tree} selectedId={selected} onSelect={setSelected} />
          <div className="space-y-4">
            <ApplicationGraphView graph={graph} selectedFeatureId={selected} onSelectFeature={setSelected} />
            {detail && base ? (
              <FeatureDetailPanel
                key={detail.id + detail.label + detail.feature_type}
                basePath={base}
                detail={detail}
                featureTypes={tree.feature_types}
                onChanged={refresh}
              />
            ) : (
              <div className="card p-4 text-xs text-slate-500">
                Select a feature in the tree or graph to see its endpoints, roles, evidence,
                authentication requirements and coverage.
              </div>
            )}
          </div>
        </div>
      )}

      {tab === "coverage" && matrix && (
        <CoverageMatrixView
          matrix={matrix}
          onSelectFeature={(id) => {
            setSelected(id);
            setTab("graph");
          }}
        />
      )}
    </div>
  );
};
