#!/usr/bin/env bash
set -euo pipefail

export HOME="${HOME:-/data/home}"
export PYTHONUNBUFFERED=1
mkdir -p /data/work /data/secrets "$HOME"
chmod 700 /data/secrets

# Recover cleanly if a previous initial git clone was interrupted before .git finished initializing
if [ -e /data/clone ] && ! git -c safe.directory=/data/clone -C /data/clone rev-parse --git-dir >/dev/null 2>&1; then
    echo "WARNING: /data/clone is not a valid git repo; cleaning before startup." >&2
    rm -rf /data/clone
fi

if [ -n "${GITHUB_APP_PEM:-}" ]; then
    (
        umask 077
        printf '%s\n' "$GITHUB_APP_PEM" > /data/secrets/github-app.pem
    )
    chmod 600 /data/secrets/github-app.pem
fi
unset GITHUB_APP_PEM

if [ -n "${BOT_CONFIG_TOML:-}" ]; then
    (
        umask 027
        printf '%s\n' "$BOT_CONFIG_TOML" > /data/config.toml
    )
fi
unset BOT_CONFIG_TOML

if [ -n "${GEMINI_API_KEY:-}" ]; then
    mkdir -p "$HOME/.gemini/antigravity-cli"
    printf '{"modelProvider":"gemini"}\n' > "$HOME/.gemini/antigravity-cli/settings.json"
fi

if [ "$#" -gt 0 ]; then
    exec "$@"
fi

exec python3 -u -m bitcoin_review_bot \
    --config /data/config.toml \
    sync-upstream \
    --interval "${POLL_INTERVAL:-300}"
