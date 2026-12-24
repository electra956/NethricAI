#!/usr/bin/env bash
# Build the images the lifecycle test needs, from source, tagged as released images would be.
#
#   deploy/e2e/build-images.sh <new-version> [<old-version> <old-git-ref>]
#
# ROOT (default: the git top level) is the source tree for the new version. The old
# version is extracted with `git archive` (the repository is not modified), built with the
# *current* edge packaging and the legacy backend Dockerfile (earlier revisions predate
# scripts/ops.py), so the upgrade path exercises a real schema migration with real data.
set -euo pipefail
NEW=$1; OLD=${2:-}; OLD_REF=${3:-}
REGISTRY=${REGISTRY:-ghcr.io/electra956}
ROOT=${ROOT:-$(git rev-parse --show-toplevel)}
GIT_DIR_SRC=${GIT_SRC:-$ROOT}
REV=$(git -c safe.directory="$GIT_DIR_SRC" -C "$GIT_DIR_SRC" rev-parse --short HEAD 2>/dev/null || echo unknown)
cd "$ROOT"
docker build -f deploy/backend.Dockerfile --build-arg VERSION="$NEW" --build-arg REVISION="$REV" \
  -t "$REGISTRY/nethric-backend:$NEW" .
docker build -f deploy/frontend.Dockerfile --build-arg VERSION="$NEW" --build-arg REVISION="$REV" \
  -t "$REGISTRY/nethric-edge:$NEW" .
if [ "${WITH_DEMO:-0}" = 1 ]; then
  docker build -f deploy/demo.Dockerfile --build-arg VERSION="$NEW" -t "$REGISTRY/nethric-demo:$NEW" .
fi
if [ -n "$OLD" ]; then
  T=$(mktemp -d)
  mkdir -p "$T/src"
  git -c safe.directory="$GIT_DIR_SRC" -C "$GIT_DIR_SRC" archive "$OLD_REF" | tar -x -C "$T/src"
  cp deploy/e2e/legacy-backend.Dockerfile deploy/frontend.Dockerfile .dockerignore "$T/src/"
  mkdir -p "$T/src/deploy/nginx" && cp deploy/nginx/* "$T/src/deploy/nginx/"
  docker build -f "$T/src/legacy-backend.Dockerfile" --build-arg VERSION="$OLD" \
    -t "$REGISTRY/nethric-backend:$OLD" "$T/src"
  docker build -f "$T/src/frontend.Dockerfile" --build-arg VERSION="$OLD" \
    -t "$REGISTRY/nethric-edge:$OLD" "$T/src"
  rm -rf "$T"
fi
docker image ls "$REGISTRY/*"
