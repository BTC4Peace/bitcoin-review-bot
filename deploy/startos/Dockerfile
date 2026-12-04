FROM python:3.12-slim-bookworm

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    HOME=/data/home \
    PATH="/usr/local/bin:/root/.local/bin:${PATH}"

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        bash \
        ca-certificates \
        curl \
        dbus \
        git \
        gnome-keyring \
        libsecret-1-0 \
        openssl \
    && rm -rf /var/lib/apt/lists/*

# Install Antigravity CLI (agy) while keeping any sibling files intact and readable
RUN HOME=/root curl -fsSL https://antigravity.google/cli/install.sh | HOME=/root bash \
    && AGY_BIN="$(find /root -maxdepth 5 -type f -name agy -perm -111 2>/dev/null | head -n 1)" \
    && test -n "$AGY_BIN" \
    && chmod -R a+rX /root \
    && ln -sf "$AGY_BIN" /usr/local/bin/agy \
    && /usr/local/bin/agy --version

WORKDIR /opt/bitcoin-review-bot
COPY app/pyproject.toml app/README.md ./
COPY app/src ./src

RUN pip install --no-cache-dir /opt/bitcoin-review-bot

COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN sed -i 's/\r$//' /usr/local/bin/entrypoint.sh \
    && chmod 755 /usr/local/bin/entrypoint.sh

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
