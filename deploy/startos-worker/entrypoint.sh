#!/usr/bin/env bash
set -euo pipefail

export PYTHONUNBUFFERED=1
mkdir -p \
    /data/clone \
    /data/worktrees/dynamic \
    /data/rag_index \
    /data/ccache \
    /data/build \
    /data/build-fuzz \
    /data/build-tsan \
    /data/build-nowallet \
    /data/build-gcc \
    /data/build-fuzz-nosan \
    /data/build-valgrind \
    /data/build-cov \
    /data/fuzz_corpora \
    /data/fuzz_discovered \
    /data/fuzz_crashes \
    /data/mutation \
    /data/tmp

# Clean stale temporary job directories from /data/tmp on startup
find /data/tmp -mindepth 1 -maxdepth 1 -exec rm -rf {} + 2>/dev/null || true

# Recover cleanly if a previous initial git clone was interrupted before .git finished initializing
if [ -d /data/clone ] && [ -n "$(ls -A /data/clone 2>/dev/null || true)" ] && ! git -C /data/clone rev-parse --git-dir >/dev/null 2>&1; then
    find /data/clone -mindepth 1 -maxdepth 1 -exec rm -rf {} +
fi

chown -R worker:worker /data

if [ "$#" -gt 0 ]; then
    exec gosu worker "$@"
fi

exec gosu worker bitcoin-audit-worker
