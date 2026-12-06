#!/usr/bin/env bash
set -euo pipefail

export PYTHONUNBUFFERED=1
mkdir -p /data/clone /data/rag_index /data/ccache /data/build /data/fuzz_corpora

# Recover cleanly if a previous initial git clone was interrupted before .git finished initializing
if [ -d /data/clone ] && [ -n "$(ls -A /data/clone 2>/dev/null || true)" ] && ! git -C /data/clone rev-parse --git-dir >/dev/null 2>&1; then
    find /data/clone -mindepth 1 -maxdepth 1 -exec rm -rf {} +
fi

chown -R worker:worker /data

if [ "$#" -gt 0 ]; then
    exec gosu worker "$@"
fi

exec gosu worker bitcoin-audit-worker
