#!/usr/bin/env bash
set -euo pipefail

export HOME="${HOME:-/data/home}"
mkdir -p /data/clone /data/work /data/secrets "$HOME"
chmod 700 /data/secrets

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

exec python3 -m bitcoin_review_bot \
    --config /data/config.toml \
    sync-upstream \
    --interval "${POLL_INTERVAL:-300}"
