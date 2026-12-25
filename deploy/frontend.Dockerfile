# syntax=docker/dockerfile:1.7
# Production dashboard + TLS edge (Phase 9). Reproducible build from package-lock.json,
# served by unprivileged nginx (non-root, port 8443).
FROM node:22.24-alpine AS build
WORKDIR /app
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

FROM nginxinc/nginx-unprivileged:1.31.7-alpine
ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="nethric-edge" \
      org.opencontainers.image.description="Nethric AI dashboard and TLS edge" \
      org.opencontainers.image.source="https://github.com/electra956/NethricAI" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"
# The upstream image lags Alpine security releases: take fixed packages at build time,
# then return to the image's unprivileged user (uid 101).
USER root
RUN apk upgrade --no-cache
USER 101
COPY deploy/nginx/nginx.conf /etc/nginx/conf.d/default.conf
COPY deploy/nginx/proxy_params.inc /etc/nginx/conf.d/proxy_params.inc
COPY deploy/nginx/redirect.inc /etc/nginx/conf.d/redirect.inc
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 8443
HEALTHCHECK --interval=15s --timeout=5s --retries=5 CMD wget -q --spider --no-check-certificate https://127.0.0.1:8443/ || exit 1
