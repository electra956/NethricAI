# syntax=docker/dockerfile:1.7
# Isolated local demo image (Phase 10, ADR-060): backend + headless Chromium + the
# simulated lab application. It runs `scripts/demo_lab.py` inside its own compose project
# (`nethric-demo`). Development profile (SQLite, ephemeral keys); never use it for real
# assessments.
ARG PYTHON_IMAGE=python:3.12.8-slim-bookworm

FROM ${PYTHON_IMAGE} AS build
ENV UV_LINK_MODE=copy UV_COMPILE_BYTECODE=1 UV_PYTHON_DOWNLOADS=never
RUN pip install --no-cache-dir uv==0.13.16
WORKDIR /app/backend
COPY backend/pyproject.toml backend/uv.lock backend/README.md ./
RUN uv sync --frozen --no-dev --extra browser --no-install-project
COPY backend/src ./src
RUN uv sync --frozen --no-dev --extra browser --no-editable

FROM ${PYTHON_IMAGE} AS runtime
ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="nethric-demo" \
      org.opencontainers.image.description="Nethric AI isolated demo (simulated target; not for real assessments)" \
      org.opencontainers.image.source="https://github.com/electra956/NethricAI" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PATH="/app/backend/.venv/bin:$PATH" \
    SECASSESS_ROOT_DIR=/app \
    SECASSESS_ENV=development PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright
WORKDIR /app/backend
COPY --from=build /app/backend /app/backend
# Browser binaries and their OS libraries are installed at build time, as root, from
# Playwright's pinned download (the version is locked in uv.lock).
RUN python -m playwright install --with-deps --only-shell chromium \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --system --gid 10001 secassess \
 && useradd --system --uid 10001 --gid secassess --home /nonexistent --shell /usr/sbin/nologin secassess \
 && install -d -o 10001 -g 10001 /var/lib/nethric
COPY prompts /app/prompts
COPY skills /app/skills
COPY backend/scripts/demo_lab.py ./scripts/demo_lab.py
USER 10001:10001
EXPOSE 8000
CMD ["python", "scripts/demo_lab.py", "run", "--fresh", "--serve", "--dir", "/var/lib/nethric/demo", "--host", "0.0.0.0"]
