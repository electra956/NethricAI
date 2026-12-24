# syntax=docker/dockerfile:1.7
# Production API image (Phase 9, ADR-057). Multi-stage, pinned base, non-root, no dev
# dependencies, no compilers in the final stage. Migrations run in a separate one-shot
# job (`migrate` service), never implicitly at API start.
ARG PYTHON_IMAGE=python:3.12.8-slim-bookworm

FROM ${PYTHON_IMAGE} AS build
ENV UV_LINK_MODE=copy UV_COMPILE_BYTECODE=1 UV_PYTHON_DOWNLOADS=never
RUN pip install --no-cache-dir uv==0.13.16
WORKDIR /app/backend
COPY backend/pyproject.toml backend/uv.lock backend/README.md ./
RUN uv sync --frozen --no-dev --no-install-project
COPY backend/src ./src
COPY backend/alembic.ini ./alembic.ini
COPY backend/alembic ./alembic
COPY backend/scripts/ops.py ./scripts/ops.py
# Non-editable install: bytecode is compiled at build time (read-only runtime).
RUN uv sync --frozen --no-dev --no-editable

FROM ${PYTHON_IMAGE} AS runtime
ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="nethric-backend" \
      org.opencontainers.image.description="Nethric AI API (policy-governed assessment platform)" \
      org.opencontainers.image.source="https://github.com/electra956/NethricAI" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PATH="/app/backend/.venv/bin:$PATH" \
    SECASSESS_ROOT_DIR=/app \
    SECASSESS_ENV=production
RUN groupadd --system --gid 10001 secassess \
 && useradd --system --uid 10001 --gid secassess --home /nonexistent --shell /usr/sbin/nologin secassess \
 && install -d -o 10001 -g 10001 -m 0750 /var/lib/nethric
WORKDIR /app/backend
COPY --from=build --chown=root:root /app/backend /app/backend
COPY --chown=root:root prompts /app/prompts
COPY --chown=root:root skills /app/skills
USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=5s --start-period=180s --retries=5 \
  CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health/ready', timeout=4).status == 200 else 1)"]
CMD ["uvicorn", "secassess.api.app:get_asgi_app", "--factory", "--host", "0.0.0.0", "--port", "8000", \
     "--proxy-headers", "--forwarded-allow-ips", "*", "--no-server-header"]
