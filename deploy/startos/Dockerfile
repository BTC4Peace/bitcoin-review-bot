FROM python:3.12-slim-trixie

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    HOME=/data/home \
    PATH="/usr/local/bin:${PATH}"

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        bash \
        ca-certificates \
        curl \
        dbus \
        git \
        gnome-keyring \
        gosu \
        libsecret-1-0 \
        openssl \
        procps \
        util-linux \
    && rm -rf /var/lib/apt/lists/*

ARG AGY_CACHE_BUST=""
# Install Antigravity CLI (agy) under root-owned /opt/agy so non-root `bot` can execute it
RUN : "${AGY_CACHE_BUST}" \
    && mkdir -p /opt/agy \
    && HOME=/opt/agy curl -fsSL https://antigravity.google/cli/install.sh | HOME=/opt/agy bash \
    && AGY_BIN="$(find /opt/agy -maxdepth 6 -type f -name agy -perm -111 2>/dev/null | head -n 1)" \
    && test -n "$AGY_BIN" \
    && chown -R root:root /opt/agy \
    && chmod -R a+rX /opt/agy \
    && ln -sf "$AGY_BIN" /usr/local/bin/agy \
    && /usr/local/bin/agy --version

WORKDIR /opt/bitcoin-review-bot
COPY app/pyproject.toml app/README.md ./
COPY app/src ./src

RUN pip install --no-cache-dir /opt/bitcoin-review-bot

RUN groupadd --system --gid 1000 bot \
    && useradd --system --uid 1000 --gid bot --home-dir /data/home --shell /usr/sbin/nologin bot \
    && mkdir -p /data/work /data/home /data/secrets /run/secrets \
    && chown -R bot:bot /data /run/secrets \
    && chmod 700 /data/secrets /run/secrets

COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN sed -i 's/\r$//' /usr/local/bin/entrypoint.sh \
    && chmod 755 /usr/local/bin/entrypoint.sh

ARG GIT_SHA=""
ARG BUILD_TIME=""
COPY app/.git_sha /tmp/.git_sha
RUN BUILD_GIT_SHA="${GIT_SHA:-$(tr -d '\r\n' < /tmp/.git_sha 2>/dev/null || true)}" \
    BUILD_TIME="${BUILD_TIME}" \
    python3 -I -c "import os; from bitcoin_review_bot.version import write_build_info; write_build_info(git_sha=os.environ.get('BUILD_GIT_SHA', ''), built_at=os.environ.get('BUILD_TIME', ''))" \
    && rm -f /tmp/.git_sha
LABEL org.opencontainers.image.revision="${GIT_SHA}" \
      org.opencontainers.image.created="${BUILD_TIME}"

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
