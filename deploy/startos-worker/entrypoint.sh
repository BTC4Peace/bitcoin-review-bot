#!/usr/bin/env bash
set -euo pipefail

export PYTHONUNBUFFERED=1

WORKER_TOP_DIRS=(
    /data/clone
    /data/worktrees
    /data/rag_index
    /data/ccache
    /data/build
    /data/build-fuzz
    /data/build-tsan
    /data/build-nowallet
    /data/build-gcc
    /data/build-fuzz-nosan
    /data/build-valgrind
    /data/build-cov
    /data/build-tidy
    /data/fuzz_corpora
    /data/fuzz_discovered
    /data/fuzz_crashes
    /data/mutation
    /data/tmp
)

WORKER_SUBDIRS=(
    /data/clone
    /data/worktrees/dynamic
    /data/rag_index
    /data/ccache
    /data/build
    /data/build-fuzz
    /data/build-tsan
    /data/build-nowallet
    /data/build-gcc
    /data/build-fuzz-nosan
    /data/build-valgrind
    /data/build-cov
    /data/build-tidy
    /data/fuzz_corpora
    /data/fuzz_discovered
    /data/fuzz_crashes
    /data/mutation
    /data/tmp
)

# Only fix ownership as root when /data or an existing non-symlink immediate child is
# still root-owned (e.g. fresh Docker volume or legacy upgrade). Avoids unconditional
# recursive chown across multi-GB caches on every restart and never follows symlinks as root.
if [ "$(id -u)" = "0" ]; then
    if [ -d /data ] && [ ! -L /data ] && [ "$(stat -c %u /data)" = "0" ]; then
        chown worker:worker /data
    fi
    for sub in "${WORKER_TOP_DIRS[@]}"; do
        if [ -e "$sub" ] && [ ! -L "$sub" ] && [ "$(stat -c %u "$sub")" = "0" ]; then
            chown -R worker:worker "$sub"
        fi
    done

    # Create subdirectories, clean stale tmp dirs, and invalidate stale Clang build caches strictly as `worker` (never as root)
    # shellcheck disable=SC2016
    gosu worker bash -euo pipefail -c '
        mkdir -p "$@"
        find /data/tmp -mindepth 1 -maxdepth 1 -exec rm -rf {} + 2>/dev/null || true
        find /tmp -mindepth 1 -maxdepth 1 -user "$(id -u)" \( -name "test_common*" -o -name "bitcoin_sock*" \) -exec rm -rf {} + 2>/dev/null || true

        STAMP_FILE="/data/.clang_toolchain_stamp"
        CLANG_MM="$(clang++ -dumpversion 2>/dev/null | cut -d. -f1,2 || true)"
        TSAN_ID="$(cat /opt/tsan-libcxx/.build_id 2>/dev/null || true)"
        CURRENT_STAMP="clang=${CLANG_MM}|tsan_libcxx=${TSAN_ID}"
        PREV_STAMP=""
        if [ -f "$STAMP_FILE" ] && [ ! -L "$STAMP_FILE" ]; then
            PREV_STAMP="$(cat "$STAMP_FILE" 2>/dev/null || true)"
        fi
        if [ -n "$CLANG_MM" ] && [ "$PREV_STAMP" != "$CURRENT_STAMP" ]; then
            echo "Toolchain changed (${PREV_STAMP:-<none>} -> ${CURRENT_STAMP}); clearing stale Clang build caches and ccache..." >&2
            for stale_dir in \
                /data/build \
                /data/build-fuzz \
                /data/build-tsan \
                /data/build-nowallet \
                /data/build-fuzz-nosan \
                /data/build-valgrind \
                /data/build-cov \
                /data/build-tidy \
                /data/ccache; do
                if [ -d "$stale_dir" ] && [ ! -L "$stale_dir" ]; then
                    find "$stale_dir" -mindepth 1 -maxdepth 1 -exec rm -rf {} + 2>/dev/null || true
                fi
            done
            if [ -d /data/mutation ] && [ ! -L /data/mutation ] && [ -d /data/mutation/build ] && [ ! -L /data/mutation/build ]; then
                find /data/mutation/build -mindepth 1 -maxdepth 1 -exec rm -rf {} + 2>/dev/null || true
            fi
            if [ -d "$STAMP_FILE" ] && [ ! -L "$STAMP_FILE" ]; then
                rm -rf "$STAMP_FILE" 2>/dev/null || mv -f "$STAMP_FILE" "${STAMP_FILE}.stale.$$"
            else
                rm -f "$STAMP_FILE"
            fi
            find /data -maxdepth 1 -name ".clang_toolchain_stamp.*" -type f -delete 2>/dev/null || true
            TMP_STAMP="$(mktemp /data/.clang_toolchain_stamp.XXXXXX)"
            printf "%s\n" "$CURRENT_STAMP" > "$TMP_STAMP"
            mv -f "$TMP_STAMP" "$STAMP_FILE"
        fi
    ' _ "${WORKER_SUBDIRS[@]}"

    # Recover cleanly if a previous initial git clone was interrupted before .git finished initializing
    if [ -d /data/clone ] && [ ! -L /data/clone ] && [ -n "$(gosu worker ls -A /data/clone 2>/dev/null || true)" ] \
        && ! gosu worker git -c safe.directory=/data/clone -C /data/clone rev-parse --git-dir >/dev/null 2>&1; then
        echo "WARNING: /data/clone is non-empty and not a valid git repo; cleaning before startup." >&2
        gosu worker find /data/clone -mindepth 1 -maxdepth 1 -exec rm -rf {} +
    fi

    if [ "$#" -gt 0 ]; then
        exec gosu worker "$@"
    fi
    exec gosu worker bitcoin-audit-worker
fi

mkdir -p "${WORKER_SUBDIRS[@]}"
find /data/tmp -mindepth 1 -maxdepth 1 -exec rm -rf {} + 2>/dev/null || true
find /tmp -mindepth 1 -maxdepth 1 -user "$(id -u)" \( -name "test_common*" -o -name "bitcoin_sock*" \) -exec rm -rf {} + 2>/dev/null || true

STAMP_FILE="/data/.clang_toolchain_stamp"
CLANG_MM="$(clang++ -dumpversion 2>/dev/null | cut -d. -f1,2 || true)"
TSAN_ID="$(cat /opt/tsan-libcxx/.build_id 2>/dev/null || true)"
CURRENT_STAMP="clang=${CLANG_MM}|tsan_libcxx=${TSAN_ID}"
PREV_STAMP=""
if [ -f "$STAMP_FILE" ] && [ ! -L "$STAMP_FILE" ]; then
    PREV_STAMP="$(cat "$STAMP_FILE" 2>/dev/null || true)"
fi
if [ -n "$CLANG_MM" ] && [ "$PREV_STAMP" != "$CURRENT_STAMP" ]; then
    echo "Toolchain changed (${PREV_STAMP:-<none>} -> ${CURRENT_STAMP}); clearing stale Clang build caches and ccache..." >&2
    for stale_dir in \
        /data/build \
        /data/build-fuzz \
        /data/build-tsan \
        /data/build-nowallet \
        /data/build-fuzz-nosan \
        /data/build-valgrind \
        /data/build-cov \
        /data/build-tidy \
        /data/ccache; do
        if [ -d "$stale_dir" ] && [ ! -L "$stale_dir" ]; then
            find "$stale_dir" -mindepth 1 -maxdepth 1 -exec rm -rf {} + 2>/dev/null || true
        fi
    done
    if [ -d /data/mutation ] && [ ! -L /data/mutation ] && [ -d /data/mutation/build ] && [ ! -L /data/mutation/build ]; then
        find /data/mutation/build -mindepth 1 -maxdepth 1 -exec rm -rf {} + 2>/dev/null || true
    fi
    if [ -d "$STAMP_FILE" ] && [ ! -L "$STAMP_FILE" ]; then
        rm -rf "$STAMP_FILE" 2>/dev/null || mv -f "$STAMP_FILE" "${STAMP_FILE}.stale.$$"
    else
        rm -f "$STAMP_FILE"
    fi
    find /data -maxdepth 1 -name '.clang_toolchain_stamp.*' -type f -delete 2>/dev/null || true
    TMP_STAMP="$(mktemp /data/.clang_toolchain_stamp.XXXXXX)"
    printf '%s\n' "$CURRENT_STAMP" > "$TMP_STAMP"
    mv -f "$TMP_STAMP" "$STAMP_FILE"
fi

if [ -d /data/clone ] && [ ! -L /data/clone ] && [ -n "$(ls -A /data/clone 2>/dev/null || true)" ] \
    && ! git -c safe.directory=/data/clone -C /data/clone rev-parse --git-dir >/dev/null 2>&1; then
    echo "WARNING: /data/clone is non-empty and not a valid git repo; cleaning before startup." >&2
    find /data/clone -mindepth 1 -maxdepth 1 -exec rm -rf {} +
fi

if [ "$#" -gt 0 ]; then
    exec "$@"
fi

exec bitcoin-audit-worker
