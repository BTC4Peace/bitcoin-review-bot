#!/usr/bin/env bash
set -euo pipefail

export HOME="${HOME:-/data/home}"
export PYTHONUNBUFFERED=1

if [ "$(id -u)" = "0" ]; then
    # Migrate existing root-owned /data volumes seamlessly to non-root `bot` (UID 1000)
    # without touching read-only bind mounts (e.g. Docker Compose /data/config.toml:ro)
    # or following symlinks created by an unprivileged user.
    if [ -d /data ] && [ ! -L /data ] && [ "$(stat -c %u /data)" = "0" ]; then
        chown bot:bot /data
    fi
    for sub in /data/work /data/clone /data/home /data/secrets; do
        if [ -e "$sub" ] && [ ! -L "$sub" ] && [ "$(stat -c %u "$sub")" = "0" ]; then
            chown -R bot:bot "$sub"
        fi
    done
    if [ -f /data/config.toml ] && [ ! -L /data/config.toml ] \
        && [ "$(stat -c %u /data/config.toml)" = "0" ] && [ -n "${BOT_CONFIG_TOML:-}" ]; then
        chown bot:bot /data/config.toml
    fi
    if [ -n "${GITHUB_APP_PEM:-}" ]; then
        mkdir -p /run/secrets
        chown bot:bot /run/secrets
        chmod 700 /run/secrets
    fi
    exec gosu bot "$0" "$@"
fi

mkdir -p /data/work "$HOME"

if [ -n "${GITHUB_APP_PEM:-}" ]; then
    mkdir -p /run/secrets
    chmod 700 /run/secrets
    (
        umask 077
        tmp_pem="$(mktemp /run/secrets/.github-app.pem.XXXXXX)"
        printf '%s\n' "$GITHUB_APP_PEM" > "$tmp_pem"
        chmod 600 "$tmp_pem"
        mv -f "$tmp_pem" /run/secrets/github-app.pem
    )
fi
unset GITHUB_APP_PEM

if [ -n "${BOT_CONFIG_TOML:-}" ]; then
    (
        umask 077
        tmp_cfg="$(mktemp /data/.config.toml.XXXXXX)"
        printf '%s\n' "$BOT_CONFIG_TOML" > "$tmp_cfg"
        chmod 600 "$tmp_cfg"
        mv -f "$tmp_cfg" /data/config.toml
    )
fi
unset BOT_CONFIG_TOML

# Only recover an interrupted initial clone when starting the default daemon command
# (never during one-shot actions like checkCredits/runDryRun), serialized via flock.
if [ "$#" -eq 0 ]; then
    (
        flock -w 30 9
        if [ -e /data/clone ] && [ ! -L /data/clone ] \
            && ! git -c safe.directory=/data/clone -C /data/clone rev-parse --git-dir >/dev/null 2>&1; then
            echo "WARNING: /data/clone is not a valid git repo; cleaning before startup." >&2
            rm -rf /data/clone
        fi
    ) 9>/data/work/.clone-init.lock
fi

if [ -n "${GEMINI_API_KEY:-}" ]; then
    mkdir -p "$HOME/.gemini/antigravity-cli"
    settings_file="$HOME/.gemini/antigravity-cli/settings.json"
    if [ ! -s "$settings_file" ]; then
        (
            umask 077
            tmp_settings="$(mktemp "$HOME/.gemini/antigravity-cli/.settings.json.XXXXXX")"
            printf '{"modelProvider":"gemini"}\n' > "$tmp_settings"
            chmod 600 "$tmp_settings"
            mv -f "$tmp_settings" "$settings_file"
        )
    fi
fi

if [ "$#" -gt 0 ]; then
    exec "$@"
fi

exec python3 -u -m bitcoin_review_bot \
    --config /data/config.toml \
    sync-upstream \
    --interval "${POLL_INTERVAL:-120}"
