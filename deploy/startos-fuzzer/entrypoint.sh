#!/usr/bin/env bash
set -euo pipefail

export PYTHONUNBUFFERED=1
mkdir -p \
    /data/clone \
    /data/worktrees \
    /data/ccache \
    /data/qa-assets \
    /data/corpora \
    /data/crashes \
    /data/harnesses/staging \
    /data/harnesses/custom \
    /data/coverage \
    /data/work/ephyra_bitcoin \
    /data/work/ephyra_suite_target \
    /data/tmp \
    /data/home

# Clean stale temporary directories from /data/tmp on startup
find /data/tmp -mindepth 1 -maxdepth 1 -exec rm -rf {} + 2>/dev/null || true

# Recover cleanly if a previous initial git clone was interrupted before .git finished initializing
if [ -d /data/clone ] && [ -n "$(ls -A /data/clone 2>/dev/null || true)" ] && ! git -C /data/clone rev-parse --git-dir >/dev/null 2>&1; then
    find /data/clone -mindepth 1 -maxdepth 1 -exec rm -rf {} +
fi

chown fuzzer:fuzzer /data
chown -R fuzzer:fuzzer \
    /data/clone \
    /data/worktrees \
    /data/ccache \
    /data/qa-assets \
    /data/corpora \
    /data/crashes \
    /data/harnesses \
    /data/coverage \
    /data/work \
    /data/tmp \
    /data/home

if [ "$#" -gt 0 ]; then
    exec gosu fuzzer "$@"
fi

exec gosu fuzzer bitcoin-fuzz-lab serve
