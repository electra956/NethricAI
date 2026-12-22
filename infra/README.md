# infra (boundary only, Phase 2)

Docker Compose for api + PostgreSQL/pgvector (Redis/Neo4j only by ADR). Requirements:
internal-only networks for the database and vault, secrets injected from a secret manager
(never committed), separate keys per service identity (policy/approval/audit), and an
egress proxy as the only route from workers to targets (Phase 3).

Blocker noted in Phase 1: Docker is not installed on the current development machine.
