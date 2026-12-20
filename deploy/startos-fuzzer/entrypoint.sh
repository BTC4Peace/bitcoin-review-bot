#!/usr/bin/env bash
set -euo pipefail

export PYTHONUNBUFFERED=1

FUZZER_TOP_DIRS=(
    /data/clone
    /data/worktrees
    /data/ccache
    /data/qa-assets
    /data/corpora
    /data/crashes
    /data/harnesses
    /data/coverage
    /data/work
    /data/tmp
    /data/home
)

FUZZER_SUBDIRS=(
    /data/clone
    /data/worktrees
    /data/ccache
    /data/qa-assets
    /data/corpora
    /data/crashes
    /data/harnesses/staging
    /data/harnesses/custom
    /data/coverage
    /data/work/ephyra_bitcoin
    /data/work/ephyra_suite_target
    /data/tmp
    /data/home
)

# Only fix ownership as root when /data or an existing non-symlink top-level mountpoint
# (e.g. separate StartOS/Docker volumes /data/crashes, /data/harnesses, /data/home) is
# still root-owned. Avoids recursive chown on every startup and never follows symlinks as root.
if [ "$(id -u)" = "0" ]; then
    if [ -d /data ] && [ ! -L /data ] && [ "$(stat -c %u /data)" = "0" ]; then
        chown fuzzer:fuzzer /data
    fi
    for sub in "${FUZZER_TOP_DIRS[@]}"; do
        if [ -e "$sub" ] && [ ! -L "$sub" ] && [ "$(stat -c %u "$sub")" = "0" ]; then
            chown -R fuzzer:fuzzer "$sub"
        fi
    done

    # Create subdirectories and clean stale tmp dirs strictly as `fuzzer` (never as root)
    # shellcheck disable=SC2016
    gosu fuzzer bash -euo pipefail -c '
        mkdir -p "$@"
        find /data/tmp -mindepth 1 -maxdepth 1 -exec rm -rf {} + 2>/dev/null || true
    ' _ "${FUZZER_SUBDIRS[@]}"

    # Recover cleanly if a previous initial git clone was interrupted before .git finished initializing
    if [ -d /data/clone ] && [ ! -L /data/clone ] && [ -n "$(gosu fuzzer ls -A /data/clone 2>/dev/null || true)" ] \
        && ! gosu fuzzer git -c safe.directory=/data/clone -C /data/clone rev-parse --git-dir >/dev/null 2>&1; then
        echo "WARNING: /data/clone is non-empty and not a valid git repo; cleaning before startup." >&2
        gosu fuzzer find /data/clone -mindepth 1 -maxdepth 1 -exec rm -rf {} +
    fi

    if [ "$#" -gt 0 ]; then
        exec gosu fuzzer "$@"
    fi
    exec gosu fuzzer bitcoin-fuzz-lab serve
fi

mkdir -p "${FUZZER_SUBDIRS[@]}"
find /data/tmp -mindepth 1 -maxdepth 1 -exec rm -rf {} + 2>/dev/null || true

if [ -d /data/clone ] && [ ! -L /data/clone ] && [ -n "$(ls -A /data/clone 2>/dev/null || true)" ] \
    && ! git -c safe.directory=/data/clone -C /data/clone rev-parse --git-dir >/dev/null 2>&1; then
    echo "WARNING: /data/clone is non-empty and not a valid git repo; cleaning before startup." >&2
    find /data/clone -mindepth 1 -maxdepth 1 -exec rm -rf {} +
fi

if [ "$#" -gt 0 ]; then
    exec "$@"
fi

exec bitcoin-fuzz-lab serve
