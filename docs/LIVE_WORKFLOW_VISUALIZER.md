# Live workflow visualizer

The **Live Workflow** view (dashboard → Plan → *Live Workflow*) draws Nethric AI's
assessment workflow as an interactive React Flow diagram, driven by real backend execution
events. It is not a static image and not an animation: a node changes only when the backend
emits an event for it.

- Architecture: [WORKFLOW_ARCHITECTURE.md](WORKFLOW_ARCHITECTURE.md).
- Event contract: [AGENT_EXECUTION_EVENTS.md](AGENT_EXECUTION_EVENTS.md).

## Using it

1. Select a project and an approved assessment in the top bar.
2. Open **Live Workflow**. The view loads:
   - the architecture (`/workflow/architecture`);
   - the full recorded history (`/workflow/events`), applied through the same reducer as
     live events;
   - the run list.

   It then opens the event stream from the last sequence number.
3. Start work from the existing screens. The diagram updates while you watch:
   - an orchestrator run from **Agent Control Center**;
   - a review wave from **Findings**;
   - imports, browser sessions and reports from their own views.

## Layout

| Area | Contents |
|---|---|
| Top toolbar | Assessment name and overall status (text and icon). Mode tabs. Stream state. Run selector. **Pause**, **Resume**, **Cancel**. **Fit**, **Full screen**, export as **SVG** or **JSON**. |
| Left sidebar | Agent registry grouped into pipeline, specialists and supporting components, each with a status. Filters: group toggles and "only nodes with activity". Clicking an entry centres the diagram on it. |
| Centre | The diagram with animated active edges, parallel specialist branches, dashed feedback loops, minimap, zoom and pan. Nodes can be expanded. |
| Right sidebar | Details of the selected node (below) |
| Bottom panel | Chronological feed with **Live activity**, **Errors**, **Approval requests** (with Approve and Reject for the selected run) and **Audit events** tabs, filterable by run or wave |

### Node cards

Each card shows:
- the agent icon and name;
- the status with an icon and a text label;
- the latest activity summary, as the assigned task;
- the measured duration of the last finished step;
- the evidence-reference count and the error count;
- the model configuration;
- any error or approval state;
- the maturity, when not operational.

### Detail panel

The detail panel shows:
- responsibility and implementation files;
- approved capabilities, each with enabled or disabled;
- assigned `SKILL.md` files;
- model configuration;
- knowledge references the run retrieved (titles and locators, not text);
- structured decision summaries: plan iterations and adaptations, follow-up decisions, test
  recommendations;
- the last 10 events with previous and new status;
- sanitized task inputs and outputs: allow-listed input keys and numeric results only;
- evidence identifiers;
- task completion states;
- execution statistics.

It never shows private model reasoning (there is none: agents are rule-based), passwords,
API keys, tokens, cookies or evidence content.

## Modes

| Mode | What you see |
|---|---|
| **Architecture** | Implementation maturity per node: Operational, Experimental, Planned, Disabled or Unavailable, evaluated at runtime (capability enabled, browser driver configured, model configured). No runtime status and no animation. |
| **Live execution** | Current state from the stream. Edges animate only while their target is planning or executing, or on a one-shot transition into a node that reports a single terminal event (verifier, audit, risk, report). Finished paths stay visible as "traversed". |
| **Execution replay** | Recorded history for the whole assessment or one run or wave, stepped through in order with play, pause, step, speed and a scrubber. A violet **HISTORICAL REPLAY** banner is always visible, and the replay state is separate from live state. The playback timer only paces recorded events; it never creates activity. |

## Controls and what they really do

| Control | Backend call | Enabled when |
|---|---|---|
| Pause | `POST …/orchestrator/runs/{id}/pause` | The selected run's status is `running`. Takes effect at the next node boundary. |
| Resume | `POST …/orchestrator/runs/{id}/resume` (human only) | `paused` or `awaiting_approval`. Approvals are still enforced. |
| Cancel | `POST …/orchestrator/runs/{id}/cancel` | The run is not final |
| Approve / Reject | Existing approval endpoints | A follow-up needs approval. The backend refuses self-approval and the wrong role. |
| Fit, Full screen | React Flow `fitView`, Fullscreen API | Always |
| Export SVG / JSON | Client-side, from current state | Always. The JSON states it is telemetry, not an audit record. |

There are no non-functional buttons: a control that cannot act is disabled and says why.

## Reconnection and refresh

- The stream uses `fetch` streaming, so the bearer token travels in a header, never in a URL.
- It resumes from the last received sequence number after a disconnect, with backoff of 1 s
  doubling up to 15 s.
- 401, 403 and 404 responses are not retried.
- The server closes each stream after its timeout, and the client reconnects immediately
  from its cursor.
- The reducer ignores any event at or below its last sequence number, so duplicates are
  harmless.
- After a page refresh the state is rebuilt from stored history. The browser check confirmed
  identical node states before and after reload.

## Accessibility and design

- Colour is never the only signal: status icon and text on nodes, registry and feed.
- A polite live region announces the latest event.
- Interactive elements are native buttons and inputs with labels.
- Palette (Phase 10.6, ADR-064; brand colours from nethricai.com): background `#030712`,
  panels `#090D16`, cards `#0F172A`, accent cyan `#00F2FE`. Status colours: completed green
  `#00E5A0`, running (planning, executing) purple `#8B5CF6`, queued and ready blue
  `#38BDF8`, awaiting approval amber `#EAB308`, failed, denied and blocked red `#F43F5E`,
  inactive gray. Active edges are purple. Cyan `#06B6D4` marks only the experimental
  maturity badge.
- Responsive: three columns on large screens. On small screens the diagram, registry and
  details stack and the page scrolls.

## Known limitations

- **Narrow screens:** the dashboard's global 240 px sidebar predates this phase and is not
  collapsible, so at phone width the workflow area is narrow. The diagram is usable (zoom and
  pan), but the overview is cramped.
- **Readability at fit:** the full diagram is about 3,000 px wide because 11 specialists sit
  on one row. At "fit" the cards are small; zoom in or use the registry to centre a node.
- **History:** events start when migration `0009` is applied. Runs from earlier releases
  have no workflow events (their audit records are unchanged).
- **Capabilities after a restart:** capability enablement is in-memory per process. After a
  restart the Architecture view correctly shows such nodes as **Disabled** until an admin
  enables them again, even though their history shows they ran.
- **Pause:** lab runs execute synchronously in about a second, so Pause is rarely clickable
  in practice.
- **Throughput:** the stream polls the database every 0.4 s per connected client. It has not
  been load-tested; there is no performance claim.
- **Browsers:** tested in headless Chromium only.

## Verification

See `docs/acceptance/phase-10.5.md` for the exact commands and results. Screenshots from the real app are in `docs/demo/workflow/`:
- backend tests;
- frontend unit tests (Vitest);
- the production build;
- a headless-browser run against the live demo backend: a new orchestrator run streamed into
  the open page, state matched after reload, and replay at the end matched live state.
