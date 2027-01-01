#!/usr/bin/env bash
set -euo pipefail

REFRESH_AGY=0
COMPOSE_ARGS=()
for arg in "$@"; do
    if [ "${arg}" = "--refresh-agy" ]; then
        REFRESH_AGY=1
    else
        COMPOSE_ARGS+=("${arg}")
    fi
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
COMPOSE_FILE="${REPO_ROOT}/deploy/docker/docker-compose.yml"

GIT_SHA=""
if command -v git >/dev/null 2>&1; then
    GIT_SHA="$(git -C "${REPO_ROOT}" rev-parse --short=7 HEAD 2>/dev/null || true)"
    if [ -n "${GIT_SHA}" ]; then
        DIRTY_OUT="$(git -C "${REPO_ROOT}" status --porcelain -- src companion pyproject.toml deploy/docker deploy/startos/entrypoint.sh deploy/startos-worker/entrypoint.sh deploy/startos-worker/THIRD_PARTY_NOTICES.md 2>/dev/null || true)"
        if [ -n "${DIRTY_OUT}" ]; then
            GIT_SHA="${GIT_SHA}-dirty"
        fi
    fi
fi
BUILD_TIME="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

ENV_ARGS=(GIT_SHA="${GIT_SHA}" BUILD_TIME="${BUILD_TIME}")
if [ "${REFRESH_AGY}" -eq 1 ]; then
    ENV_ARGS+=(AGY_CACHE_BUST="${BUILD_TIME}")
    echo "Building with GIT_SHA=${GIT_SHA:-<none>} BUILD_TIME=${BUILD_TIME} AGY_CACHE_BUST=${BUILD_TIME}"
else
    echo "Building with GIT_SHA=${GIT_SHA:-<none>} BUILD_TIME=${BUILD_TIME}"
fi

if [ "${#COMPOSE_ARGS[@]}" -gt 0 ]; then
    exec env "${ENV_ARGS[@]}" \
        docker compose -f "${COMPOSE_FILE}" up -d --build "${COMPOSE_ARGS[@]}"
else
    exec env "${ENV_ARGS[@]}" \
        docker compose -f "${COMPOSE_FILE}" up -d --build
fi
