FROM python:3.12-slim-trixie

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    HF_HOME=/opt/audit-worker/hf_cache \
    WORKER_BUGS_JSONL=/opt/audit-worker/data/bugs.jsonl \
    PATH="/usr/local/bin:${PATH}"

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        capnproto \
        ccache \
        clang \
        cmake \
        curl \
        fonts-dejavu-core \
        git \
        gosu \
        libboost-dev \
        libcapnp-dev \
        libclang-rt-dev \
        libevent-dev \
        libqrencode-dev \
        libsqlite3-dev \
        libzmq3-dev \
        lld \
        llvm \
        ninja-build \
        pkg-config \
        procps \
        qt6-base-dev \
        qt6-l10n-tools \
        qt6-tools-dev \
        util-linux \
    && rm -rf /var/lib/apt/lists/*

# Install pyzmq and pycapnp using clang so functional ZMQ & IPC tests run without gcc/g++
RUN CC=clang CXX=clang++ pip install --no-cache-dir pyzmq pycapnp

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
    && mkdir -p /data/clone /data/worktrees/dynamic /data/rag_index /data/ccache /data/build /data/build-fuzz /data/fuzz_corpora /data/tmp /run/worker-public \
    && chown -R worker:worker /data

COPY entrypoint.sh /usr/local/bin/entrypoint.sh
COPY THIRD_PARTY_NOTICES.md /opt/audit-worker/THIRD_PARTY_NOTICES.md
RUN sed -i 's/\r$//' /usr/local/bin/entrypoint.sh \
    && chmod 755 /usr/local/bin/entrypoint.sh \
    && chmod 644 /opt/audit-worker/THIRD_PARTY_NOTICES.md

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
