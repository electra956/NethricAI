/**
 * Server-Sent Events client for the workflow stream.
 *
 * `fetch` streaming is used instead of `EventSource` so the bearer token travels in the
 * Authorization header (never in a URL). The client resumes from the last received event
 * id after every disconnect, so no event is skipped and none is applied twice (the
 * reducer is idempotent by sequence number as a second guard).
 */
import { getStoredToken } from "../../api.ts";
import type { WorkflowEvent } from "./model.ts";

export interface SseMessage {
  id: string | null;
  event: string;
  data: string;
}

/** Parse complete SSE messages from a buffer; returns the unparsed remainder. */
export function parseSse(buffer: string): { messages: SseMessage[]; rest: string } {
  const normalized = buffer.replace(/\r\n/g, "\n");
  const blocks = normalized.split("\n\n");
  const rest = blocks.pop() ?? "";
  const messages: SseMessage[] = [];
  for (const block of blocks) {
    let id: string | null = null;
    let event = "message";
    const data: string[] = [];
    for (const line of block.split("\n")) {
      if (!line || line.startsWith(":")) continue;
      const idx = line.indexOf(":");
      const field = idx === -1 ? line : line.slice(0, idx);
      const value = idx === -1 ? "" : line.slice(idx + 1).replace(/^ /, "");
      if (field === "id") id = value;
      else if (field === "event") event = value;
      else if (field === "data") data.push(value);
    }
    if (data.length > 0 || id !== null) messages.push({ id, event, data: data.join("\n") });
  }
  return { messages, rest };
}

export type StreamStatus = "connecting" | "live" | "reconnecting" | "offline";

export interface StreamOptions {
  url: string; // without query string
  after: number;
  onEvent: (ev: WorkflowEvent) => void;
  onStatus: (s: StreamStatus, detail?: string) => void;
}

/** Start streaming; returns a stop function. Reconnects with capped backoff. */
export function connectWorkflowStream(opts: StreamOptions): () => void {
  let cursor = opts.after;
  let stopped = false;
  let controller: AbortController | null = null;
  let failures = 0;
  let timer: number | null = null;

  const schedule = (ms: number) => {
    if (stopped) return;
    timer = window.setTimeout(run, ms);
  };

  async function run(): Promise<void> {
    if (stopped) return;
    controller = new AbortController();
    opts.onStatus(failures === 0 ? "connecting" : "reconnecting");
    const headers = new Headers({ Accept: "text/event-stream", "Last-Event-ID": String(cursor) });
    const token = getStoredToken();
    if (token) headers.set("Authorization", `Bearer ${token}`);
    try {
      const resp = await fetch(`${opts.url}?after=${cursor}&timeout=120`, {
        headers,
        credentials: "include",
        signal: controller.signal,
      });
      if (!resp.ok || !resp.body) {
        if (resp.status === 401 || resp.status === 403 || resp.status === 404) {
          opts.onStatus("offline", `Stream refused (HTTP ${resp.status})`);
          return; // authorization problems are not retried automatically
        }
        throw new Error(`HTTP ${resp.status}`);
      }
      failures = 0;
      opts.onStatus("live");
      const reader = resp.body.getReader();
      const decoder = new TextDecoder();
      let buf = "";
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        buf += decoder.decode(value, { stream: true });
        const { messages, rest } = parseSse(buf);
        buf = rest;
        for (const m of messages) {
          if (m.event !== "workflow") continue;
          const ev = JSON.parse(m.data) as WorkflowEvent;
          if (ev.seq > cursor) cursor = ev.seq;
          opts.onEvent(ev);
        }
      }
      schedule(250); // server closed the stream on its timeout: resume from cursor
    } catch (e) {
      if (stopped) return;
      failures += 1;
      const wait = Math.min(15000, 1000 * 2 ** Math.min(failures - 1, 4));
      opts.onStatus("reconnecting", e instanceof Error ? e.message : "connection lost");
      schedule(wait);
    }
  }

  void run();
  return () => {
    stopped = true;
    if (timer !== null) window.clearTimeout(timer);
    controller?.abort();
    opts.onStatus("offline");
  };
}
