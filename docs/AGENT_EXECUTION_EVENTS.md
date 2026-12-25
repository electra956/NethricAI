# Agent execution events

Workflow events are the single source of truth for the Live Workflow visualizer. The diagram
nodes, the edges, the activity feed, refresh recovery and replay are all derived from the
same ordered stream.

> Workflow events are **operational telemetry**. They are not a compliance record and they
> authorize nothing. The append-only, hash-chained audit log is the record of what happened
> (ADR-063).

## Contract

`WorkflowEvent` is defined in
`backend/src/secassess/contracts/workflow.py`:

| Field | Meaning |
|---|---|
| `seq` | Strictly increasing sequence number. It is the stream cursor and the `Last-Event-ID`. |
| `event_id` | Unique id (`wfe_…`) |
| `at` | UTC timestamp |
| `project_id` | Owning project. Readers are checked by the project guard. |
| `assessment_id` | The approved engagement, or `project` for project-wide events such as registries and model tests |
| `correlation_id` | Orchestrator run id or review wave id |
| `agent_id` | Workflow node id from the catalog (`orchestrator`, `recon`, `specialist.api`, …) |
| `task_id` | Orchestrator task id, `wave:domain`, or the policy decision id |
| `kind` | `node.started`, `node.finished`, `node.interrupted`, `review.started`, `review.task`, or `audit:<action>` |
| `prev_status` / `status` | The node's previous and new display status (see below) |
| `label` | Short status text (≤ 80 characters) |
| `summary` | Redacted, bounded activity summary (≤ 400 characters) |
| `duration_ms` | Measured duration of a finished step |
| `evidence_refs` | Identifiers only: evidence, decision, candidate and report ids (≤ 20) |
| `error` | Reason for a failure or denial (≤ 300 characters) |
| `feedback` | `replan`, `missing_evidence` or `analyst_input` |
| `source` | `orchestrator`, `review_wave` or `audit` |
| `audit_seq` | The audit event it was projected from, if any |

### Statuses

Colour is never the only signal: every status also has a text label and an icon.

| Status | Colour | Meaning |
|---|---|---|
| `idle`, `unavailable`, `skipped`, `cancelled` | Gray | No activity, not available, skipped or cancelled |
| `queued`, `ready` | Blue | Waiting to run, or initialized (e.g. "Run initialized") |
| `planning`, `executing` (shown as "Running") | Purple | Rule-based planning, or an approved task is running |
| `completed` | Green | Finished successfully |
| `awaiting_approval` | Amber | Waiting for a human, or paused |
| `blocked`, `failed`, `denied` | Red | Blocked or inconclusive, failed, timed out, invalid result, or denied by policy or a human |

Colours follow ADR-064 (Phase 10.6); Phase 10.5 used cyan for executing and amber for blocked.

## Producers

1. **Orchestrator graph nodes** (`orchestrator/engine.py`, `_node_event`). Each node emits
   `node.started` before it runs and `node.finished` after it returns, with a
   `time.monotonic()` duration.
   - A human-approval interrupt emits `node.interrupted`.
   - Task nodes take their finished status from the task's state: done → completed,
     denied → denied, failed → failed, and so on.
   - Mapping from graph nodes to workflow nodes:

     | Graph node | Workflow node |
     |---|---|
     | `validate_scope` | scope |
     | `plan`, `evaluate_observations`, `identify_gaps` | orchestrator |
     | `inventory`, `normalize` | recon |
     | `map_features` | mapping |
     | `retrieve_knowledge` | rag |
     | `recommend_tests` | planning |
     | `policy_review`, `await_approvals` | governance |

2. **Specialist review waves** (`review/waves.py`). Each specialist emits `review.started`
   when its thread begins. A `review.task` event follows when its level has been accepted,
   carrying the final status, candidate ids, the measured duration and
   `feedback=missing_evidence` when it reported missing evidence.

3. **Audit projection** (`workflow/events.py`, `project_audit`).
   `DatabaseAuditLog.add_listener` delivers every *committed* audit event to a pure mapping
   function. Projected actions:
   - engagement registration and status;
   - policy decisions, approvals and gate refusals;
   - recon imports and protective controls;
   - browser sessions;
   - knowledge retrieval, knowledge graph and memory;
   - prompt manifests (prompt and SKILL.md nodes);
   - model tests and calls;
   - capability enablement;
   - orchestrator run lifecycle: started, awaiting approval, pause, resume, finished;
   - plan iterations;
   - review waves;
   - candidates, verification, independent audit and human review;
   - report generation.

   Not projected:
   - per-request browser traffic and per-observation records, because they are high-volume;
   - the global kill switch, because it is not attributable to a project. The dashboard
     header shows it.

## Safety properties

- **Never blocks execution.**
  - Every emit is wrapped; a failure increments a counter (`dropped` in `/workflow/state`)
    and is otherwise ignored.
  - An audit listener that raises is counted in `listener_errors` and never affects the
    audit append. This is tested.
- **Redacted and bounded.**
  - Text is built only from known fields, passed through `redact_text` and truncated.
  - Observation bodies, prompts, retrieved text, credentials, cookies and evidence content
    are never included.
  - Tests check that the demo password and captured `Set-Cookie` values never appear.
- **Project-isolated.**
  - All routes sit under `/projects/{project_id}` behind the structural guard (ADR-054), and
    an engagement of another project returns 404.
  - Events are stored with `project_id` and deleted with the project (`ON DELETE CASCADE`).
- **Not authority.** No component reads workflow events to make a decision.

## API

| Route | Purpose |
|---|---|
| `GET …/engagements/{id}/workflow/architecture` | Nodes, edges, runtime maturity, lab-validation flag |
| `GET …/engagements/{id}/workflow/state` | Latest event per node, counts, `last_seq`, runs |
| `GET …/engagements/{id}/workflow/events?after=&limit=&correlation_id=` | Ordered history (catch-up and replay) |
| `GET …/engagements/{id}/workflow/stream?after=&timeout=` | `text/event-stream`. Each message is `id: <seq>`, `event: workflow`, `data: <WorkflowEvent JSON>`. Resumes after the `Last-Event-ID` header. A keepalive comment is sent every 10 s. The stream closes after `timeout` seconds (default 60, at most 300) with `event: reconnect`, so clients re-authenticate periodically. |
| `POST /projects/{pid}/orchestrator/runs/{run_id}/pause` | Pause at the next node boundary (human analysts only) |

## Pause and resume

`pause` sets a durable flag on the run. Before each graph node (except `finalize`), the node
guard checks it:
1. cancellation, the kill switch, scope and budget are checked first;
2. if the flag is set, the run records the audit event `paused` and stops at a LangGraph
   `interrupt`;
3. the run view reports `status: "paused"`.

`resume` (existing, human-only) clears the flag and continues from the checkpoint.

Pause can only take effect *between* nodes, while a run is executing. Lab runs finish in
about a second, so in practice the Pause button is rarely enabled; the backend test pauses a
real run mid-flight.

## Storage

- Table `workflow_events`, created by Alembic migration `0009_phase10_5_workflow`, which
  also adds `orchestrator_runs.paused`.
- The table is not append-only at the database level, because it is telemetry.
- Events written before 0.10.5 do not exist: history starts when the migration is applied.
