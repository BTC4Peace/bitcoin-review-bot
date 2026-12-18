# Stage 1: Build pinned brunoerg/bcore-mutation CLI binary (pinned commit has no Cargo.lock)
FROM rust:slim-trixie AS mutation-builder

RUN apt-get -o Acquire::http::Pipeline-Depth=0 -o Acquire::Retries=3 update \
    && apt-get -o Acquire::http::Pipeline-Depth=0 -o Acquire::Retries=3 install -y --no-install-recommends \
        ca-certificates \
        git \
        libssl-dev \
        pkg-config \
    && rm -rf /var/lib/apt/lists/* \
    && git clone https://github.com/brunoerg/bcore-mutation.git /tmp/bcore-mutation \
    && git -C /tmp/bcore-mutation checkout 6b14252e8d7e0d6edb4b2fbdc694e43102d2509b \
    && cargo build --release --manifest-path /tmp/bcore-mutation/Cargo.toml \
    && install -m 755 /tmp/bcore-mutation/target/release/bcore-mutation /usr/local/bin/bcore-mutation \
    && rm -rf /tmp/bcore-mutation

# Stage 2: Build TSan-instrumented LLVM 19 libc++ + libc++abi (matching upstream Bitcoin Core TSan CI)
FROM debian:trixie-slim AS tsan-libcxx-builder

RUN apt-get -o Acquire::http::Pipeline-Depth=0 -o Acquire::Retries=3 update \
    && apt-get -o Acquire::http::Pipeline-Depth=0 -o Acquire::Retries=3 install -y --no-install-recommends \
        ca-certificates \
        clang-19 \
        cmake \
        git \
        libclang-rt-19-dev \
        ninja-build \
        python3 \
    && rm -rf /var/lib/apt/lists/* \
    && git clone --depth=1 --branch llvmorg-19.1.7 --filter=blob:none --sparse \
        https://github.com/llvm/llvm-project.git /tmp/llvm-project \
    && git -C /tmp/llvm-project sparse-checkout init --cone \
    && git -C /tmp/llvm-project sparse-checkout set cmake runtimes libcxx libcxxabi libunwind llvm/cmake llvm/utils/llvm-lit third-party \
    && cmake -G Ninja -S /tmp/llvm-project/runtimes -B /tmp/tsan-build \
        -DCMAKE_BUILD_TYPE=Release \
        -DLLVM_ENABLE_RUNTIMES="libcxx;libcxxabi" \
        -DLLVM_USE_SANITIZER=Thread \
        -DCMAKE_C_COMPILER=clang-19 \
        -DCMAKE_CXX_COMPILER=clang++-19 \
        -DLLVM_TARGETS_TO_BUILD=Native \
        -DLLVM_ENABLE_PER_TARGET_RUNTIME_DIR=OFF \
        -DLLVM_INCLUDE_TESTS=OFF \
        -DLIBCXXABI_USE_LLVM_UNWINDER=OFF \
        -DLIBCXXABI_INCLUDE_TESTS=OFF \
        -DLIBCXX_HARDENING_MODE=debug \
        -DLIBCXX_INCLUDE_TESTS=OFF \
        -DLIBCXX_INCLUDE_BENCHMARKS=OFF \
        -DCMAKE_INSTALL_PREFIX=/opt/tsan-libcxx \
    && cmake --build /tmp/tsan-build \
    && cmake --install /tmp/tsan-build \
    && rm -rf /tmp/llvm-project /tmp/tsan-build

# Stage 3: Final isolated worker image
FROM python:3.12-slim-trixie

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    HF_HOME=/opt/audit-worker/hf_cache \
    WORKER_BUGS_JSONL=/opt/audit-worker/data/bugs.jsonl \
    PATH="/usr/lib/llvm-19/bin:/usr/local/bin:${PATH}"

RUN apt-get -o Acquire::http::Pipeline-Depth=0 -o Acquire::Retries=3 update \
    && apt-get -o Acquire::http::Pipeline-Depth=0 -o Acquire::Retries=3 install -y --no-install-recommends \
        ca-certificates \
        capnproto \
        ccache \
        clang-19 \
        clang-tidy-19 \
        cmake \
        curl \
        fonts-dejavu-core \
        g++ \
        git \
        gosu \
        libboost-dev \
        libcapnp-dev \
        libclang-rt-19-dev \
        libevent-dev \
        libqrencode-dev \
        libsqlite3-dev \
        libzmq3-dev \
        lld-19 \
        llvm-19 \
        ninja-build \
        pkg-config \
        procps \
        qt6-base-dev \
        qt6-l10n-tools \
        qt6-tools-dev \
        util-linux \
        valgrind \
    && rm -rf /var/lib/apt/lists/* \
    && ln -sf /usr/bin/clang-19 /usr/local/bin/clang \
    && ln -sf /usr/bin/clang++-19 /usr/local/bin/clang++ \
    && ln -sf /usr/bin/clang-tidy-19 /usr/local/bin/clang-tidy \
    && ln -sf /usr/bin/lld-19 /usr/local/bin/lld \
    && ln -sf /usr/bin/ld.lld-19 /usr/local/bin/ld.lld \
    && ln -sf /usr/bin/llvm-cov-19 /usr/local/bin/llvm-cov \
    && ln -sf /usr/bin/llvm-profdata-19 /usr/local/bin/llvm-profdata \
    && ln -sf /usr/bin/llvm-symbolizer-19 /usr/local/bin/llvm-symbolizer \
    && ln -sf /usr/bin/llvm-symbolizer-19 /usr/bin/llvm-symbolizer

COPY --from=mutation-builder /usr/local/bin/bcore-mutation /usr/local/bin/bcore-mutation
COPY --from=tsan-libcxx-builder /opt/tsan-libcxx /opt/tsan-libcxx

# Install pyzmq, pycapnp, and ruff (fast Python lint) using clang-19 so functional ZMQ & IPC tests run cleanly
RUN CC=clang-19 CXX=clang++-19 pip install --no-cache-dir pyzmq pycapnp ruff

# Install CPU-only PyTorch first to avoid pulling CUDA bloat
RUN pip install --no-cache-dir --index-url https://download.pytorch.org/whl/cpu torch \
    && pip install --no-cache-dir faiss-cpu sentence-transformers tree-sitter-cpp

# Install pinned upstream static AST and historical bug RAG packages
RUN mkdir -p /opt/audit-worker/data /opt/audit-worker/hf_cache \
    && git clone https://github.com/brunoerg/bcore-mutation-plan.git /tmp/bcore-mutation-plan \
    && git -C /tmp/bcore-mutation-plan checkout 1dffae0184cc6188ba6f247effd507579ad4ab5a \
    && pip install --no-cache-dir /tmp/bcore-mutation-plan \
    && rm -rf /tmp/bcore-mutation-plan \
    && git clone https://github.com/brunoerg/bcore-mutation-rag.git /tmp/bcore-mutation-rag \
    && git -C /tmp/bcore-mutation-rag checkout d6a6facfa2915adad115bd0cfa84814f9c8701ed \
    && BUGS_SRC="$(find /tmp/bcore-mutation-rag -maxdepth 4 -type f -name 'bugs.jsonl' | head -n 1)" \
    && test -n "$BUGS_SRC" \
    && cp "$BUGS_SRC" /opt/audit-worker/data/bugs.jsonl \
    && pip install --no-cache-dir /tmp/bcore-mutation-rag \
    && rm -rf /tmp/bcore-mutation-rag

# Pre-cache BAAI/bge-base-en-v1.5 embeddings model for offline StartOS execution
RUN python3 -c "from sentence_transformers import SentenceTransformer; SentenceTransformer('BAAI/bge-base-en-v1.5')" \
    && chmod -R a+rX /opt/audit-worker

WORKDIR /opt/audit-worker/app
COPY app/pyproject.toml ./
COPY app/bitcoin_audit_worker ./bitcoin_audit_worker

RUN pip install --no-cache-dir --no-deps /opt/audit-worker/app

RUN groupadd --system --gid 1000 worker \
    && useradd --system --uid 1000 --gid worker --home-dir /data --shell /usr/sbin/nologin worker \
    && mkdir -p \
        /data/clone \
        /data/worktrees/dynamic \
        /data/rag_index \
        /data/ccache \
        /data/build \
        /data/build-fuzz \
        /data/build-tsan \
        /data/build-nowallet \
        /data/build-gcc \
        /data/build-fuzz-nosan \
        /data/build-valgrind \
        /data/build-cov \
        /data/fuzz_corpora \
        /data/fuzz_discovered \
        /data/fuzz_crashes \
        /data/mutation \
        /data/tmp \
        /run/worker-public \
    && chown -R worker:worker /data

COPY entrypoint.sh /usr/local/bin/entrypoint.sh
COPY THIRD_PARTY_NOTICES.md /opt/audit-worker/THIRD_PARTY_NOTICES.md
RUN sed -i 's/\r$//' /usr/local/bin/entrypoint.sh \
    && chmod 755 /usr/local/bin/entrypoint.sh \
    && chmod 644 /opt/audit-worker/THIRD_PARTY_NOTICES.md

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
