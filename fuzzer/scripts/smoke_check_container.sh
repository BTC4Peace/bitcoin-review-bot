#!/usr/bin/env bash
set -euo pipefail

echo "==> Checking core toolchain binaries..."
clang-20 --version
clang++-20 --version
llvm-cov --version
llvm-profdata --version
llvm-symbolizer --version
ld.lld --version
rustc --version
cargo --version
ephyra --help >/dev/null
afl_ldd="$(ldd /usr/local/bin/afl-fuzz)"
if printf '%s\n' "$afl_ldd" | grep -q "not found"; then
    echo "ERROR: afl-fuzz has missing shared libraries:" >&2
    printf '%s\n' "$afl_ldd" >&2
    exit 1
fi
hfuzz_ldd="$(ldd /usr/local/bin/honggfuzz)"
if printf '%s\n' "$hfuzz_ldd" | grep -q "not found"; then
    echo "ERROR: honggfuzz has missing shared libraries:" >&2
    printf '%s\n' "$hfuzz_ldd" >&2
    exit 1
fi
(afl-fuzz -h 2>&1 || true) | grep -qi "afl-fuzz"
afl-clang-lto --version
afl-clang-lto++ --version
(honggfuzz --help 2>&1 || true) | grep -qi "honggfuzz"
hfuzz-clang --version
hfuzz-clang++ --version
valgrind --version
cmake --version
ninja --version
ccache --version
capnp --version
pkg-config --modversion capnp libzmq
/usr/local/bin/agy --version
bitcoin-fuzz-lab --help >/dev/null

echo "==> Checking Ephyra vendoring and runtime symlinks..."
test -d /opt/ephyra/vendor
test -f /opt/ephyra/.cargo/config.toml
test -L /opt/bitcoin
test -d /opt/ephyra/case-studies/bitcoin/cluster-mempool
test -L /opt/ephyra/case-studies/bitcoin/cluster-mempool/target

echo "==> Running C++20 live compile & link smoke tests..."
TMP_SMOKE="$(mktemp -d /tmp/fuzz-lab-smoke.XXXXXX)"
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

clang++-20 -std=c++20 -O1 -g -fsanitize=address,undefined -fuse-ld=lld \
    "$TMP_SMOKE/smoke.cpp" -o "$TMP_SMOKE/smoke_asan"
"$TMP_SMOKE/smoke_asan"

clang++-20 -std=c++20 -O1 -g -fprofile-instr-generate -fcoverage-mapping -fuse-ld=lld \
    "$TMP_SMOKE/smoke.cpp" -o "$TMP_SMOKE/smoke_cov"
LLVM_PROFILE_FILE="$TMP_SMOKE/smoke.profraw" "$TMP_SMOKE/smoke_cov"
test -f "$TMP_SMOKE/smoke.profraw"

afl-clang-lto++ -std=c++20 -O1 -g -fuse-ld=lld "$TMP_SMOKE/smoke.cpp" -o "$TMP_SMOKE/smoke_afl"
test -x "$TMP_SMOKE/smoke_afl"

CCACHE_DIR="$TMP_SMOKE/ccache" ccache afl-clang-lto++ -std=c++20 -O1 -g -fuse-ld=lld \
    "$TMP_SMOKE/smoke.cpp" -o "$TMP_SMOKE/smoke_afl_ccache"
test -x "$TMP_SMOKE/smoke_afl_ccache"

CCACHE_DIR="$TMP_SMOKE/ccache" AFL_LLVM_CMPLOG=1 ccache afl-clang-lto++ -std=c++20 -O1 -g -fuse-ld=lld \
    "$TMP_SMOKE/smoke.cpp" -o "$TMP_SMOKE/smoke_afl_cmplog"
test -x "$TMP_SMOKE/smoke_afl_cmplog"

cat > "$TMP_SMOKE/fuzz_smoke.cpp" <<'EOF'
#include <cstddef>
#include <cstdint>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    return (data != nullptr && size > 0 && data[0] == 0x42) ? 0 : 0;
}
EOF

clang++-20 -std=c++20 -O1 -g -fsanitize=fuzzer,address,undefined -fuse-ld=lld \
    "$TMP_SMOKE/fuzz_smoke.cpp" -o "$TMP_SMOKE/smoke_libfuzzer"
test -x "$TMP_SMOKE/smoke_libfuzzer"

hfuzz-clang++ -std=c++20 "$TMP_SMOKE/smoke.cpp" -o "$TMP_SMOKE/smoke_hfuzz"
test -x "$TMP_SMOKE/smoke_hfuzz"

echo "==> Container toolchain & compile smoke check PASSED."
