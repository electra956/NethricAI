# Backend image for an *earlier* source revision (upgrade testing only). Same hardening as
# deploy/backend.Dockerfile, minus files that did not exist yet (scripts/ops.py).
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
# Editable, as the old code locates prompts/skills relative to its source tree.
RUN uv sync --frozen --no-dev

FROM ${PYTHON_IMAGE} AS runtime
ARG VERSION=dev
LABEL org.opencontainers.image.version="${VERSION}"
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PATH="/app/backend/.venv/bin:$PATH"
RUN groupadd --system --gid 10001 secassess \
 && useradd --system --uid 10001 --gid secassess --home /nonexistent --shell /usr/sbin/nologin secassess \
 && install -d -o 10001 -g 10001 -m 0750 /var/lib/nethric
WORKDIR /app/backend
COPY --from=build /app/backend /app/backend
COPY prompts /app/prompts
COPY skills /app/skills
USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=5s --start-period=180s --retries=5 \
  CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health/ready', timeout=4).status == 200 else 1)"]
CMD ["uvicorn", "secassess.api.app:get_asgi_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips", "*"]
