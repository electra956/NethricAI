# frontend (boundary only, Phase 4)

Planned stack: React, TypeScript, Tailwind CSS, React Flow.

Owns the analyst UI: engagements, approval queue, evidence viewer, mapping graph and review.
It talks to the backend **API only**. It never holds secrets, never calls tools, and never
constructs authorization decisions. Approval actions send a human approval to the approval
service. The UI cannot approve on behalf of an agent.

Not scaffolded yet (ADR-010).
