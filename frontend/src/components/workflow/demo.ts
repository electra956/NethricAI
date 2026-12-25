/**
 * Management demo (Phase 10.6): replay of a *recorded* isolated-lab run.
 *
 * The fixture at /demo/recorded-lab-run.json was exported from a real run of the pipeline
 * against the bundled simulated lab target. The replay only re-applies those recorded events
 * through the same reducer as live mode; timers pace playback and never create events.
 * Demo mode never calls the backend API.
 */
import type { Architecture, WorkflowEvent } from "./model.ts";

export interface DemoFinding {
  id: string;
  title: string;
  domain: string;
  state: string;
  severity: string;
  confirmed: boolean;
  feature_ids: string[];
  test_case_ids: string[];
  evidence_ids: string[];
}

export interface DemoFixture {
  meta: {
    kind: "recorded_isolated_lab_run";
    note: string;
    recorded_at: string;
    backend_commit: string;
    engagement: { name: string; environment: string; version: number };
  };
  architecture: Architecture;
  events: WorkflowEvent[];
  overview: import("../nethric/types.ts").Overview;
  findings: DemoFinding[];
}

export const DEMO_URL = "/demo/recorded-lab-run.json";

export function isDemoFixture(x: unknown): x is DemoFixture {
  const f = x as Partial<DemoFixture> | null;
  return Boolean(
    f && f.meta?.kind === "recorded_isolated_lab_run" && f.architecture && Array.isArray(f.events) && f.overview,
  );
}

/**
 * Playback offsets (ms from start) for each recorded event, in sequence order.
 * Real gaps are kept up to `maxGapMs` (long idle periods are shortened) and divided by speed.
 */
export function replaySchedule(events: readonly WorkflowEvent[], speed = 1, maxGapMs = 900): number[] {
  const sorted = [...events].sort((a, b) => a.seq - b.seq);
  const out: number[] = [];
  let t = 0;
  let prev: number | null = null;
  for (const e of sorted) {
    const at = Date.parse(e.at);
    if (prev !== null && !Number.isNaN(at)) t += Math.min(Math.max(at - prev, 0), maxGapMs) / Math.max(speed, 0.1);
    if (!Number.isNaN(at)) prev = at;
    out.push(Math.round(t));
  }
  return out;
}

/** How many events are due at `elapsedMs` (binary search over the schedule). */
export function dueCount(schedule: readonly number[], elapsedMs: number): number {
  let lo = 0;
  let hi = schedule.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (schedule[mid] <= elapsedMs) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}
