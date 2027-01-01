#!/usr/bin/env bash
set -euo pipefail

echo "==> Checking bitcoin-audit-worker core toolchain binaries..."
python3 --version
clang --version
clang++ --version
CLANG_VER="$(clang++ -dumpversion)"
grep -Eq '^23\.' <<< "${CLANG_VER}"
g++ --version
clang-tidy --version
llvm-config --version
llvm-config --cmakedir
llvm-cov --version
llvm-profdata --version
ld.lld --version
cmake --version
ninja --version
ccache --version
valgrind --version
RUFF_VER="$(ruff --version)"
echo "${RUFF_VER}"
grep -Eq '^ruff 0\.17\.8\b' <<< "${RUFF_VER}"
bcore-mutation --help >/dev/null
WORKER_VERSION_OUT="$(bitcoin-audit-worker --version)"
echo "${WORKER_VERSION_OUT}"
grep -Eq '^bitcoin-audit-worker [0-9]+\.[0-9]+\.[0-9]+ \(.*src=[0-9a-f]{12}.*built=[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\)$' <<< "${WORKER_VERSION_OUT}"
bitcoin-audit-worker --help >/dev/null
bash -n /usr/local/bin/entrypoint.sh

echo "==> Checking bundled RAG assets, TSan libc++, and Python imports..."
test -f /opt/audit-worker/data/bugs.jsonl
test -d /opt/audit-worker/hf_cache
test -d /opt/tsan-libcxx/lib
test -d /opt/tsan-libcxx/include/c++/v1
test -s /opt/tsan-libcxx/.build_id
grep -q '_LIBCPP_ABI_BOUNDED_ITERATORS' /opt/tsan-libcxx/include/c++/v1/__config_site
grep -q '_LIBCPP_ABI_BOUNDED_UNIQUE_PTR' /opt/tsan-libcxx/include/c++/v1/__config_site
grep -q '_LIBCPP_HARDENING_MODE_DEFAULT' /opt/tsan-libcxx/include/c++/v1/__config_site
python3 - <<'PY'
import capnp
import faiss
import mutant_rag.records
import sentence_transformers
import tree_sitter_cpp
import zmq
import bitcoin_audit_worker.alt_macro_probe
import bitcoin_audit_worker.dynamic_runner
import bitcoin_audit_worker.rag_engine
import bitcoin_audit_worker.server
import bitcoin_audit_worker.version
import bitcoin_audit_worker.webhook
info = bitcoin_audit_worker.version.get_build_info()
assert len(info.src_sha) == 12, f"Missing src_sha in build info: {info}"
assert info.built_at, f"Missing built_at in build info: {info}"
records = list(mutant_rag.records.load_records("/opt/audit-worker/data/bugs.jsonl"))
assert records, "Loaded 0 records from /opt/audit-worker/data/bugs.jsonl"
assert all(getattr(r, "project", None) == "bitcoin-core" for r in records), (
    f"Unexpected non-bitcoin-core project(s) in bugs.jsonl: "
    f"{sorted({getattr(r, 'project', None) for r in records})}"
)
print(f"bitcoin_audit_worker imports OK ({len(records)} bitcoin-core RAG records)")
PY

echo "==> Running C++20 live compile & link smoke tests (ASan/UBSan, TSan+libc++, Valgrind, clang-tidy+plugin, GCC, USDT)..."
TMP_SMOKE="$(mktemp -d /tmp/audit-worker-smoke.XXXXXX)"
trap 'rm -rf "$TMP_SMOKE"' EXIT

cat > "$TMP_SMOKE/smoke.cpp" <<'EOF'
#include <iostream>
#include <string_view>
#include <vector>

int main() {
    std::vector<int> v{1, 2, 3};
    std::string_view sv = "ok";
    return (v.size() == 3 && sv == "ok") ? 0 : 1;
}
EOF

clang++ -std=c++20 -O1 -g -fsanitize=address,undefined -fuse-ld=lld \
    "$TMP_SMOKE/smoke.cpp" -o "$TMP_SMOKE/smoke_asan"
"$TMP_SMOKE/smoke_asan"

clang++ -std=c++20 -O1 -g -fsanitize=thread -fuse-ld=lld \
    -nostdinc++ -nostdlib++ -isystem /opt/tsan-libcxx/include/c++/v1 \
    -L/opt/tsan-libcxx/lib -Wl,-rpath,/opt/tsan-libcxx/lib \
    "$TMP_SMOKE/smoke.cpp" -lc++ -lc++abi -lpthread -o "$TMP_SMOKE/smoke_tsan"
test -x "$TMP_SMOKE/smoke_tsan"

clang++ -std=c++20 -O1 -g -fuse-ld=lld "$TMP_SMOKE/smoke.cpp" -o "$TMP_SMOKE/smoke_vg"
valgrind --error-exitcode=1 --quiet "$TMP_SMOKE/smoke_vg"

clang-tidy --checks='-*,bugprone-nondeterministic-pointer-iteration-order,bugprone-raw-memory-call-on-non-trivial-type' \
    "$TMP_SMOKE/smoke.cpp" -- -std=c++20
LLVM_INCDIR="$(llvm-config --includedir)"
test -f "${LLVM_INCDIR}/clang-tidy/ClangTidyModule.h"
cat > "$TMP_SMOKE/smoke_tidy_plugin.cpp" <<'EOF'
#include <clang-tidy/ClangTidyCheck.h>
#include <clang-tidy/ClangTidyModule.h>

class SmokeTidyCheck final : public clang::tidy::ClangTidyCheck {
public:
    SmokeTidyCheck(clang::StringRef Name, clang::tidy::ClangTidyContext* Context)
        : clang::tidy::ClangTidyCheck(Name, Context) {}
};

class SmokeTidyModule final : public clang::tidy::ClangTidyModule {
public:
    void addCheckFactories(clang::tidy::ClangTidyCheckFactories& CheckFactories) override {
        CheckFactories.registerCheck<SmokeTidyCheck>("smoke-tidy-check");
    }
};

static clang::tidy::ClangTidyModuleRegistry::Add<SmokeTidyModule>
    X("smoke-tidy-module", "Smoke-test clang-tidy plugin.");
EOF
clang++ -std=c++20 -shared -fPIC -fno-rtti -fno-exceptions \
    -isystem "${LLVM_INCDIR}" \
    "$TMP_SMOKE/smoke_tidy_plugin.cpp" -o "$TMP_SMOKE/libsmoke-tidy.so"
SMOKE_TIDY_CHECKS="$(clang-tidy --load="$TMP_SMOKE/libsmoke-tidy.so" \
    --checks='-*,smoke-tidy-check' --list-checks)"
grep -Eq '^[[:space:]]*smoke-tidy-check$' <<< "${SMOKE_TIDY_CHECKS}"
clang-tidy --load="$TMP_SMOKE/libsmoke-tidy.so" \
    --checks='-*,smoke-tidy-check,bugprone-nondeterministic-pointer-iteration-order' \
    "$TMP_SMOKE/smoke.cpp" -- -std=c++20

g++ -std=c++20 -O1 "$TMP_SMOKE/smoke.cpp" -o "$TMP_SMOKE/smoke_gcc"
"$TMP_SMOKE/smoke_gcc"

cat > "$TMP_SMOKE/smoke_usdt.cpp" <<'EOF'
#define SDT_USE_VARIADIC 1
#define _SDT_HAS_SEMAPHORES 1
#include <sys/sdt.h>

extern "C" {
unsigned short smoke_ev0_semaphore __attribute__((unused)) = 0;
unsigned short smoke_ev1_semaphore __attribute__((unused)) = 0;
unsigned short smoke_ev12_semaphore __attribute__((unused)) = 0;
}

void smoke_usdt_probe(int a, int b, int c, int d, int e, int f, int g, int h, int i, int j, int k, int l) {
    STAP_PROBEV(smoke, ev0);
    STAP_PROBEV(smoke, ev1, a);
    STAP_PROBEV(smoke, ev12, a, b, c, d, e, f, g, h, i, j, k, l);
}
EOF

clang++ -std=c++20 -Wall -Wextra -Wgnu -Wextra-semi -Wunused-macros \
    -Wunreachable-code-aggressive -Werror -fsyntax-only "$TMP_SMOKE/smoke_usdt.cpp"

echo "==> bitcoin-audit-worker container toolchain & compile smoke check PASSED."
