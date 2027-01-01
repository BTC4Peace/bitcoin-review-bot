# Stage 1: Build pinned brunoerg/ephyra + vendored offline Cargo cache
FROM rust:slim-trixie AS ephyra-builder

ENV DEBIAN_FRONTEND=noninteractive \
    CARGO_HOME=/opt/ephyra/.cargo

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        clang \
        git \
        libclang-dev \
        libssl-dev \
        llvm \
        pkg-config \
    && rm -rf /var/lib/apt/lists/* \
    && git clone https://github.com/brunoerg/ephyra.git /opt/ephyra \
    && git -C /opt/ephyra checkout 31401e3954226f3e65895377894f61a8235e4638 \
    && cargo build --release --manifest-path /opt/ephyra/Cargo.toml \
    && install -m 755 /opt/ephyra/target/release/ephyra /usr/local/bin/ephyra \
    && SYNC_ARGS="" \
    && for manifest in /opt/ephyra/case-studies/bitcoin/cluster-mempool/Cargo.toml /opt/ephyra/cluster-mempool/Cargo.toml; do \
        if [ -f "$manifest" ]; then SYNC_ARGS="$SYNC_ARGS --sync $manifest"; fi; \
       done \
    && cargo vendor --manifest-path /opt/ephyra/Cargo.toml $SYNC_ARGS /opt/ephyra/vendor \
    && mkdir -p /opt/ephyra/.cargo \
    && printf '[source.crates-io]\nreplace-with = "vendored-sources"\n\n[source.vendored-sources]\ndirectory = "/opt/ephyra/vendor"\n' > /opt/ephyra/.cargo/config.toml \
    && rm -rf /opt/ephyra/target /opt/ephyra/.cargo/registry /opt/ephyra/.cargo/git /opt/ephyra/.git \
    && chmod -R a+rX /opt/ephyra /usr/local/rustup /usr/local/cargo

# Stage 2: Build Clang-20 AFL++ (source-only + LTO + CMPLOG) and Honggfuzz
FROM debian:trixie-slim AS fuzz-engines-builder

ENV DEBIAN_FRONTEND=noninteractive \
    PATH="/usr/lib/llvm-20/bin:${PATH}"

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        gnupg \
    && curl -fsSL https://apt.llvm.org/llvm-snapshot.gpg.key | gpg --dearmor -o /usr/share/keyrings/llvm-archive-keyring.gpg \
    && printf 'deb [signed-by=/usr/share/keyrings/llvm-archive-keyring.gpg] https://apt.llvm.org/trixie/ llvm-toolchain-trixie-20 main\n' > /etc/apt/sources.list.d/llvm-20.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
        binutils-dev \
        build-essential \
        clang-20 \
        cmake \
        git \
        libblocksruntime-dev \
        libclang-rt-20-dev \
        libunwind-dev \
        lld-20 \
        llvm-20 \
        llvm-20-dev \
        llvm-20-linker-tools \
        pkg-config \
        python3 \
    && rm -rf /var/lib/apt/lists/* \
    && ln -sf /usr/bin/ld.lld-20 /usr/local/bin/ld.lld \
    && ln -sf /usr/bin/lld-20 /usr/local/bin/lld \
    && git clone --depth=1 --branch v5.05c https://github.com/AFLplusplus/AFLplusplus.git /tmp/aflpp \
    && make -C /tmp/aflpp -j"$(nproc)" CC=clang-20 CXX=clang++-20 LLVM_CONFIG=llvm-config-20 source-only \
    && make -C /tmp/aflpp DESTDIR=/opt/aflpp-rootfs PREFIX=/usr/local install \
    && test -x /opt/aflpp-rootfs/usr/local/bin/afl-clang-lto \
    && test -x /opt/aflpp-rootfs/usr/local/bin/afl-clang-lto++ \
    && rm -rf /tmp/aflpp \
    && git clone --depth=1 --branch 2.6 https://github.com/google/honggfuzz.git /opt/honggfuzz \
    && make -C /opt/honggfuzz -j"$(nproc)" CC=clang-20 CXX=clang++-20 \
    && rm -rf /opt/honggfuzz/.git \
    && chmod -R a+rX /opt/aflpp-rootfs /opt/honggfuzz

# Stage 3: Final standalone runtime image for bitcoin-fuzz-lab
FROM python:3.12-slim-trixie

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    RUSTUP_HOME=/usr/local/rustup \
    EPHYRA_DIR=/opt/ephyra \
    CARGO_HOME=/opt/ephyra/.cargo \
    CARGO_NET_OFFLINE=true \
    PATH="/usr/lib/llvm-20/bin:/usr/local/cargo/bin:/usr/local/bin:${PATH}"

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        gnupg \
    && curl -fsSL https://apt.llvm.org/llvm-snapshot.gpg.key | gpg --dearmor -o /usr/share/keyrings/llvm-archive-keyring.gpg \
    && printf 'deb [signed-by=/usr/share/keyrings/llvm-archive-keyring.gpg] https://apt.llvm.org/trixie/ llvm-toolchain-trixie-20 main\n' > /etc/apt/sources.list.d/llvm-20.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
        binutils \
        capnproto \
        ccache \
        clang-20 \
        cmake \
        g++ \
        git \
        gosu \
        libblocksruntime0 \
        libboost-dev \
        libcapnp-dev \
        libclang-rt-20-dev \
        libevent-dev \
        libsqlite3-dev \
        libunwind8 \
        libzmq3-dev \
        lld-20 \
        llvm-20 \
        llvm-20-linker-tools \
        ninja-build \
        pkg-config \
        procps \
        util-linux \
        valgrind \
        zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*

# Install Antigravity CLI (agy) under root-owned /opt/agy so non-root `fuzzer` can execute it
RUN mkdir -p /opt/agy \
    && HOME=/opt/agy curl -fsSL https://antigravity.google/cli/install.sh | HOME=/opt/agy bash \
    && AGY_BIN="$(find /opt/agy -maxdepth 6 -type f -name agy -perm -111 2>/dev/null | head -n 1)" \
    && test -n "$AGY_BIN" \
    && chown -R root:root /opt/agy \
    && chmod -R a+rX /opt/agy \
    && ln -sf "$AGY_BIN" /usr/local/bin/agy \
    && /usr/local/bin/agy --version

COPY --from=ephyra-builder /usr/local/rustup /usr/local/rustup
COPY --from=ephyra-builder /usr/local/cargo /usr/local/cargo
COPY --from=ephyra-builder /usr/local/bin/ephyra /usr/local/bin/ephyra
COPY --from=ephyra-builder /opt/ephyra /opt/ephyra
COPY --from=fuzz-engines-builder /opt/aflpp-rootfs/usr/local /usr/local
COPY --from=fuzz-engines-builder /opt/honggfuzz /opt/honggfuzz

RUN ln -sfn /data/work/ephyra_bitcoin /opt/bitcoin \
    && if [ -d /opt/ephyra/case-studies/bitcoin/cluster-mempool ]; then \
        rm -rf /opt/ephyra/case-studies/bitcoin/cluster-mempool/target \
        && ln -sfn /data/work/ephyra_suite_target /opt/ephyra/case-studies/bitcoin/cluster-mempool/target; \
       fi \
    && ln -sf /opt/honggfuzz/honggfuzz /usr/local/bin/honggfuzz \
    && ln -sf /opt/honggfuzz/hfuzz_cc/hfuzz-clang /usr/local/bin/hfuzz-clang \
    && ln -sf /opt/honggfuzz/hfuzz_cc/hfuzz-clang++ /usr/local/bin/hfuzz-clang++ \
    && ln -sf /usr/bin/llvm-cov-20 /usr/local/bin/llvm-cov \
    && ln -sf /usr/bin/llvm-profdata-20 /usr/local/bin/llvm-profdata \
    && ln -sf /usr/bin/llvm-symbolizer-20 /usr/local/bin/llvm-symbolizer \
    && ln -sf /usr/bin/ld.lld-20 /usr/local/bin/ld.lld

WORKDIR /opt/fuzz-lab/app
COPY fuzzer/pyproject.toml ./
COPY fuzzer/bitcoin_fuzz_lab ./bitcoin_fuzz_lab

RUN pip install --no-cache-dir --no-deps /opt/fuzz-lab/app

RUN groupadd --system --gid 1000 fuzzer \
    && useradd --system --uid 1000 --gid fuzzer --home-dir /data/home --shell /usr/sbin/nologin fuzzer \
    && mkdir -p \
        /data/clone \
        /data/worktrees \
        /data/ccache \
        /data/qa-assets \
        /data/corpora \
        /data/crashes \
        /data/harnesses/staging \
        /data/harnesses/custom \
        /data/coverage \
        /data/work \
        /data/tmp \
        /data/home \
    && chown -R fuzzer:fuzzer /data \
    && chown -R fuzzer:fuzzer /opt/ephyra/.cargo

COPY deploy/startos-fuzzer/entrypoint.sh /usr/local/bin/entrypoint.sh
COPY deploy/startos-fuzzer/THIRD_PARTY_NOTICES.md /opt/fuzz-lab/THIRD_PARTY_NOTICES.md
RUN sed -i 's/\r$//' /usr/local/bin/entrypoint.sh \
    && chmod 755 /usr/local/bin/entrypoint.sh \
    && chmod 644 /opt/fuzz-lab/THIRD_PARTY_NOTICES.md

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
