/**
 * One workflow state source for the Command Center (Phase 10.6): either the live backend
 * (recorded history + SSE stream, exactly as the Live Workflow view loads it) or the
 * management demo (replay of a recorded isolated-lab run, never touching the API).
 */
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { apiFetch } from "../../api.ts";
import { errMsg } from "../nethric/kit.tsx";
import { DEMO_URL, dueCount, isDemoFixture, replaySchedule, type DemoFixture } from "./demo.ts";
import { applyEvent, applyEvents, initialState, type Architecture, type WorkflowEvent, type WorkflowState } from "./model.ts";
import { connectWorkflowStream, type StreamStatus } from "./stream.ts";

export async function fetchAllEvents(base: string, correlation?: string): Promise<WorkflowEvent[]> {
  const out: WorkflowEvent[] = [];
  let after = 0;
  for (let page = 0; page < 50; page++) {
    const q = new URLSearchParams({ after: String(after), limit: "2000" });
    if (correlation) q.set("correlation_id", correlation);
    const rows = await apiFetch<WorkflowEvent[]>(`${base}/events?${q.toString()}`);
    out.push(...rows);
    if (rows.length < 2000) break;
    after = rows[rows.length - 1].seq;
  }
  return out;
}

export interface DemoControls {
  fixture: DemoFixture;
  playing: boolean;
  speed: number;
  done: number;
  total: number;
  toggle: () => void;
  restart: () => void;
  skipToEnd: () => void;
  setSpeed: (s: number) => void;
}

export interface WorkflowSource {
  arch: Architecture | null;
  state: WorkflowState | null;
  stream: { status: StreamStatus; detail?: string };
  error: string | null;
  demo: DemoControls | null;
}

/** `base` is the engagement's `/workflow` API prefix; ignored in demo mode. */
export function useWorkflowSource(base: string | null, demo: boolean): WorkflowSource {
  const [arch, setArch] = useState<Architecture | null>(null);
  const [state, setState] = useState<WorkflowState | null>(null);
  const [stream, setStream] = useState<{ status: StreamStatus; detail?: string }>({ status: "offline" });
  const [error, setError] = useState<string | null>(null);

  /* ---------------------------------------------------------------- live */
  useEffect(() => {
    if (demo || !base) return;
    let stop: (() => void) | null = null;
    let cancelled = false;
    setArch(null);
    setState(null);
    setError(null);
    (async () => {
      try {
        const a = await apiFetch<Architecture>(`${base}/architecture`);
        const history = await fetchAllEvents(base);
        if (cancelled) return;
        const s = applyEvents(initialState(a), history);
        setArch(a);
        setState(s);
        stop = connectWorkflowStream({
          url: `${base}/stream`,
          after: s.lastSeq,
          onEvent: (ev) => setState((cur) => (cur ? applyEvent(cur, ev) : cur)),
          onStatus: (status, detail) => setStream({ status, detail }),
        });
      } catch (e) {
        if (!cancelled) setError(errMsg(e));
      }
    })();
    return () => {
      cancelled = true;
      stop?.();
    };
  }, [base, demo]);

  /* ---------------------------------------------------------------- demo */
  const [fixture, setFixture] = useState<DemoFixture | null>(null);
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState(1);
  const [done, setDone] = useState(0);
  const clock = useRef({ startedAt: 0, offset: 0 });
  const doneRef = useRef(0);
  const setPosition = (n: number) => {
    doneRef.current = n;
    setDone(n);
  };

  useEffect(() => {
    if (!demo) return;
    let cancelled = false;
    setError(null);
    setStream({ status: "offline", detail: "demo replay" });
    (async () => {
      try {
        // Plain fetch of a static file shipped with the UI: no API call, no credentials.
        const res = await fetch(DEMO_URL, { credentials: "omit" });
        const body: unknown = await res.json();
        if (!isDemoFixture(body)) throw new Error("Demo recording is missing or malformed");
        if (cancelled) return;
        setFixture(body);
        setArch(body.architecture);
        setState(initialState(body.architecture));
        setPosition(0);
        clock.current = { startedAt: performance.now(), offset: 0 };
        setPlaying(true);
      } catch (e) {
        if (!cancelled) setError(errMsg(e, "Could not load the demo recording"));
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [demo]);

  const events = useMemo(() => (fixture ? [...fixture.events].sort((a, b) => a.seq - b.seq) : []), [fixture]);
  const schedule = useMemo(() => replaySchedule(events, speed), [events, speed]);

  // Pace playback of recorded events; each tick applies only events whose time has come.
  useEffect(() => {
    if (!demo || !fixture || !playing) return;
    const t = window.setInterval(() => {
      const elapsed = clock.current.offset + (performance.now() - clock.current.startedAt);
      const n = dueCount(schedule, elapsed);
      const prev = doneRef.current;
      if (n > prev) {
        const batch = events.slice(prev, n);
        setPosition(n);
        setState((cur) => (cur ? applyEvents(cur, batch) : cur));
      }
      if (n >= events.length) setPlaying(false);
    }, 120);
    return () => window.clearInterval(t);
  }, [demo, fixture, playing, schedule, events]);

  const toggle = useCallback(() => {
    setPlaying((p) => {
      if (p) {
        clock.current.offset += performance.now() - clock.current.startedAt;
      } else {
        clock.current.startedAt = performance.now();
      }
      return !p;
    });
  }, []);
  const restart = useCallback(() => {
    if (!fixture) return;
    setState(initialState(fixture.architecture));
    setPosition(0);
    clock.current = { startedAt: performance.now(), offset: 0 };
    setPlaying(true);
  }, [fixture]);
  const skipToEnd = useCallback(() => {
    if (!fixture) return;
    setState(applyEvents(initialState(fixture.architecture), events));
    setPosition(events.length);
    setPlaying(false);
  }, [fixture, events]);
  const changeSpeed = useCallback(
    (s: number) => {
      // Keep the current position when the pace changes.
      const pos = schedule[Math.max(0, done - 1)] ?? 0;
      const next = replaySchedule(events, s);
      clock.current = { startedAt: performance.now(), offset: next[Math.max(0, done - 1)] ?? pos * (speed / s) };
      setSpeed(s);
    },
    [schedule, events, done, speed],
  );

  return {
    arch,
    state,
    stream,
    error,
    demo:
      demo && fixture
        ? { fixture, playing, speed, done, total: events.length, toggle, restart, skipToEnd, setSpeed: changeSpeed }
        : null,
  };
}
