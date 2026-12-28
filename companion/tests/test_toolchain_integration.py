"""Real-toolchain integration tests for bitcoin-audit-worker.

Exercises the worker's actual flag/env builders and runner functions against
real native C++/LLVM/libFuzzer/Valgrind toolchains on tiny self-contained C++
fixtures (no Bitcoin Core clone required), plus a real HTTP scale/concurrency
latency check for ``/v1/health`` and ``/v1/health?minimal=1``.

On hosts lacking native Linux toolchains (e.g. Windows dev machines or minimal
Python-only test environments), native-toolchain tests skip cleanly unless
``WORKER_REQUIRE_TOOLCHAIN_TESTS=1`` is set (as in the blocking Ubuntu CI job).
"""

from __future__ import annotations

import base64
import http.client
import json
import os
import shlex
import shutil
import statistics
import subprocess
import tempfile
import threading
import time
import unittest
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any
from unittest import mock

from bitcoin_audit_worker import alt_macro_probe, fuzz_deep_runner, mutation_runner
from bitcoin_audit_worker.dynamic_runner import (
    DEFAULT_LLVM_SYMBOLIZER,
    DynamicConfig,
    build_fuzz_cmake_configure_cmd,
    build_primary_cmake_configure_cmd,
    build_sanitizer_env,
    reset_lsan_probe_cache,
)
from bitcoin_audit_worker.fuzz_deep_runner import (
    _compact_discovered_corpus,
    _count_discovered_seeds,
    _save_private_crash,
    build_cov_cmake_configure_cmd,
    build_fuzz_nosan_cmake_configure_cmd,
    build_valgrind_cmake_configure_cmd,
    list_private_crashes,
    run_deep_fuzz,
    run_fuzz_coverage,
    run_valgrind_fuzz,
)
from bitcoin_audit_worker.git_sync import GitCloneManager
from bitcoin_audit_worker.proc_utils import configure_ram_guard, get_ram_guard_config
from bitcoin_audit_worker.rag_engine import RagEngine
from bitcoin_audit_worker.server import (
    WorkerConfig,
    build_server,
    serve_until_stopped,
)
from bitcoin_audit_worker.static_analyzer import StaticAnalyzer
from bitcoin_audit_worker.tsan_matrix_runner import build_tsan_cmake_configure_cmd

_LIBSTDCXX_UBSAN_SUPPRESSIONS = "\n".join(
    [
        "unsigned-integer-overflow:*/include/c++/",
        "implicit-integer-sign-change:*/include/c++/",
        "implicit-integer-sign-change:*/new_allocator.h",
        "implicit-signed-integer-truncation:*/include/c++/",
        "implicit-unsigned-integer-truncation:*/include/c++/",
        "shift-base:*/include/c++/",
        "",
    ]
)


def _is_toolchain_required() -> bool:
    return (
        os.environ.get("WORKER_REQUIRE_TOOLCHAIN_TESTS", "").strip().lower()
        in ("1", "true", "yes")
    )


_RUNTIME_PROBE_CACHE: dict[str, str] = {}
_RUNTIME_PROBE_LOCK = threading.Lock()


def _extract_cmake_defines(cmd: Sequence[str]) -> dict[str, str]:
    """Parse ``-DKEY=VALUE`` definitions from a CMake configure command list."""
    defines: dict[str, str] = {}
    for arg in cmd:
        if arg.startswith("-D") and "=" in arg:
            key, val = arg[2:].split("=", 1)
            defines[key] = val
    return defines


def _find_tool(name: str) -> str | None:
    if name == "llvm-symbolizer" and Path(DEFAULT_LLVM_SYMBOLIZER).exists():
        return DEFAULT_LLVM_SYMBOLIZER
    return shutil.which(name)


def _probe_clang_runtime(kind: str) -> str:
    """Return empty string if clang++ + lld can compile/link ``kind``, else error detail."""
    with _RUNTIME_PROBE_LOCK:
        cached = _RUNTIME_PROBE_CACHE.get(kind)
    if cached is not None:
        return cached

    if kind == "asan_ubsan":
        src = "int main() { return 0; }\n"
        flags = ["-O1", "-g", "-fsanitize=address,undefined,integer,float-divide-by-zero", "-fuse-ld=lld"]
    elif kind == "fuzzer":
        src = (
            "#include <cstddef>\n"
            "#include <cstdint>\n"
            'extern "C" int LLVMFuzzerTestOneInput(const uint8_t*, size_t) { return 0; }\n'
        )
        flags = ["-O1", "-g", "-fsanitize=fuzzer,address,undefined,integer,float-divide-by-zero", "-fuse-ld=lld"]
    elif kind == "profile":
        src = "int main() { return 0; }\n"
        flags = ["-O1", "-g", "-fprofile-instr-generate", "-fcoverage-mapping", "-fuse-ld=lld"]
    elif kind == "usdt":
        err = ""
        try:
            proc = subprocess.run(
                ["clang++", "-std=c++20", "-fsyntax-only", "-x", "c++", "-"],
                input=alt_macro_probe._USDT_PROBE_SOURCE,
                capture_output=True,
                text=True,
                timeout=15.0,
                check=False,
            )
            if proc.returncode != 0:
                err = (proc.stderr or proc.stdout or f"rc={proc.returncode}").strip()[:300]
        except (OSError, subprocess.SubprocessError) as exc:
            err = str(exc)
        with _RUNTIME_PROBE_LOCK:
            _RUNTIME_PROBE_CACHE[kind] = err
        return err
    else:
        return f"unknown runtime probe kind: {kind}"

    err = ""
    try:
        with tempfile.TemporaryDirectory(prefix="worker_rt_probe_") as tmp:
            root = Path(tmp).resolve()
            cpp = root / "probe.cpp"
            out_bin = root / "probe_bin"
            cpp.write_text(src, encoding="utf-8")
            proc = subprocess.run(
                ["clang++", "-std=c++17", *flags, str(cpp), "-o", str(out_bin)],
                cwd=root,
                capture_output=True,
                text=True,
                timeout=30.0,
                check=False,
            )
            if proc.returncode != 0 or not out_bin.is_file():
                err = (proc.stderr or proc.stdout or f"rc={proc.returncode}").strip()[:300]
    except (OSError, subprocess.SubprocessError) as exc:
        err = str(exc)

    with _RUNTIME_PROBE_LOCK:
        _RUNTIME_PROBE_CACHE[kind] = err
    return err


def _require_native_toolchain(
    test_case: unittest.TestCase,
    *,
    tools: Sequence[str],
    clang_runtimes: Sequence[str] = (),
) -> None:
    """Skip cleanly when native Linux toolchains are absent; fail loudly in blocking CI."""
    required = _is_toolchain_required()
    if os.name != "posix":
        msg = "requires native POSIX/Linux C++ toolchain (skipped on non-POSIX host)"
        if required:
            test_case.fail(f"WORKER_REQUIRE_TOOLCHAIN_TESTS=1 but {msg}")
        test_case.skipTest(msg)

    missing = [tool for tool in tools if not _find_tool(tool)]
    if missing:
        msg = f"missing native toolchain binary(ies): {', '.join(missing)}"
        if required:
            test_case.fail(f"WORKER_REQUIRE_TOOLCHAIN_TESTS=1 but {msg}")
        test_case.skipTest(msg)

    if not required:
        for rt in clang_runtimes:
            err = _probe_clang_runtime(rt)
            if err:
                test_case.skipTest(f"clang++ runtime {rt!r} unavailable on this host: {err}")


def _make_base_dynamic_config(root: Path) -> DynamicConfig:
    """Create an isolated DynamicConfig anchored strictly inside ``root``."""
    return DynamicConfig(
        enabled=True,
        worktree_dir=root / "wt",
        build_dir=root / "build",
        fuzz_build_dir=root / "build-fuzz",
        ccache_dir=root / "ccache",
        fuzz_corpora_dir=root / "fuzz_corpora",
        tmp_dir=root / "tmp",
        tsan_build_dir=root / "build-tsan",
        nowallet_build_dir=root / "build-nowallet",
        gcc_build_dir=root / "build-gcc",
        fuzz_nosan_build_dir=root / "build-fuzz-nosan",
        valgrind_build_dir=root / "build-valgrind",
        cov_build_dir=root / "build-cov",
        fuzz_discovered_dir=root / "fuzz_discovered",
        fuzz_crashes_dir=root / "fuzz_crashes",
        mutation_dir=root / "mutation",
        build_jobs=2,
        link_jobs=1,
        fuzz_jobs=1,
        fuzz_seconds_per_target=2,
        fuzz_deep_seconds=2,
        fuzz_timeout_s=120.0,
        valgrind_timeout_s=120.0,
        overall_timeout_s=300.0,
        qa_assets_url="file:///nonexistent-qa-assets",
        idle_fuzz_enabled=False,
        max_worker_ram_gb=16,
        min_host_free_ram_gb=0,
    )


def _write_ubsan_suppressions(worktree_dir: Path, content: str = "# empty\n") -> Path:
    supp = worktree_dir / "test" / "sanitizer_suppressions" / "ubsan"
    supp.parent.mkdir(parents=True, exist_ok=True)
    supp.write_text(content, encoding="utf-8")
    return supp


def _run_git_cmd(repo_dir: Path, args: Sequence[str]) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=repo_dir,
        capture_output=True,
        text=True,
        timeout=30.0,
        check=True,
    )
    return proc.stdout.strip()


def _http_get_json(
    port: int,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    timeout_s: float = 10.0,
) -> tuple[int, dict[str, Any], float]:
    t0 = time.monotonic()
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout_s)
    try:
        conn.request("GET", path, headers=dict(headers or {}))
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8")
        elapsed = time.monotonic() - t0
        return resp.status, json.loads(raw), elapsed
    finally:
        conn.close()


class _ReadyRagEngine(RagEngine):
    """Minimal self-contained RagEngine already in ready state for HTTP health tests."""

    def __init__(self, index_dir: Path) -> None:
        super().__init__(index_dir, embedder_name="hashing", use_hashing_embedder=True)
        with self._state_lock:
            self._state = "ready"
            self._records = 1
            self._dataset_sha256 = "0" * 64
            self._built_at = "2026-01-01T00:00:00Z"
            self._error = ""


class _ToolchainTestMixin(unittest.TestCase):
    """Manage process-wide RAM guard and LSan probe cache cleanly per test."""

    def setUp(self) -> None:
        super().setUp()
        orig_max, orig_min = get_ram_guard_config()
        self.addCleanup(configure_ram_guard, orig_max, orig_min)
        configure_ram_guard(16.0, 0.25)
        reset_lsan_probe_cache()
        self.addCleanup(reset_lsan_probe_cache)


class TestWorkerDebugFlagContract(unittest.TestCase):
    """Verify every worker CMake builder preserves full -O1 -g -fno-omit-frame-pointer."""

    def test_all_cmake_builders_preserve_full_g_and_sanitizer_env_contract(self) -> None:
        with tempfile.TemporaryDirectory(prefix="worker_flags_") as tmp:
            root = Path(tmp).resolve()
            cfg = _make_base_dynamic_config(root)
            wt = cfg.worktree_dir
            wt.mkdir(parents=True, exist_ok=True)
            ubsan_supp = _write_ubsan_suppressions(wt, "unsigned-integer-overflow:Example::Fn\n")

            builders = {
                "primary": build_primary_cmake_configure_cmd(wt, cfg.build_dir, cfg),
                "fuzz": build_fuzz_cmake_configure_cmd(wt, cfg.fuzz_build_dir, cfg),
                "tsan": build_tsan_cmake_configure_cmd(wt, cfg.tsan_build_dir, cfg),
                "cov": build_cov_cmake_configure_cmd(wt, cfg.cov_build_dir, cfg),
                "valgrind": build_valgrind_cmake_configure_cmd(wt, cfg.valgrind_build_dir, cfg),
                "fuzz_nosan": build_fuzz_nosan_cmake_configure_cmd(wt, cfg.fuzz_nosan_build_dir, cfg),
            }
            for name, cmd in builders.items():
                defines = _extract_cmake_defines(cmd)
                self.assertEqual(
                    defines.get("CMAKE_C_FLAGS_RELWITHDEBINFO"),
                    "-O1 -g -fno-omit-frame-pointer",
                    f"{name} builder C RelWithDebInfo flags drifted",
                )
                self.assertEqual(
                    defines.get("CMAKE_CXX_FLAGS_RELWITHDEBINFO"),
                    "-O1 -g -fno-omit-frame-pointer",
                    f"{name} builder CXX RelWithDebInfo flags drifted",
                )
                for arg in cmd:
                    self.assertNotIn("-g1", arg, f"{name} builder must never pass -g1")
                    self.assertNotIn(
                        "-gline-tables-only",
                        arg,
                        f"{name} builder must never pass -gline-tables-only",
                    )

            env = build_sanitizer_env(wt, cfg, detect_leaks=False)
            self.assertIn(f"suppressions={ubsan_supp}", env["UBSAN_OPTIONS"])
            self.assertIn("halt_on_error=1", env["UBSAN_OPTIONS"])
            self.assertIn("print_stacktrace=1", env["UBSAN_OPTIONS"])
            self.assertIn("report_error_type=1", env["UBSAN_OPTIONS"])
            self.assertIn("abort_on_error=1", env["ASAN_OPTIONS"])
            self.assertIn("detect_leaks=0", env["ASAN_OPTIONS"])

            # Verify _extract_cmake_defines preserves '=' inside flag values.
            primary_defines = _extract_cmake_defines(builders["primary"])
            self.assertEqual(primary_defines["CMAKE_COMPILE_WARNING_AS_ERROR"], "ON")
            fuzz_defines = _extract_cmake_defines(builders["fuzz"])
            self.assertEqual(fuzz_defines["CMAKE_COMPILE_WARNING_AS_ERROR"], "ON")
            self.assertEqual(primary_defines["CMAKE_CXX_FLAGS"], "-ftrivial-auto-var-init=pattern")
            self.assertEqual(primary_defines["CMAKE_EXE_LINKER_FLAGS"], "-fuse-ld=lld")
            self.assertEqual(
                primary_defines["CMAKE_JOB_POOLS"],
                f"compile={cfg.build_jobs};link={cfg.link_jobs}",
            )

    def test_toolchain_gate_skips_when_absent_and_fails_when_required(self) -> None:
        with mock.patch.dict(os.environ, {"WORKER_REQUIRE_TOOLCHAIN_TESTS": "0"}):
            with mock.patch("os.name", "posix"), mock.patch.object(
                shutil, "which", return_value=None
            ):
                with self.assertRaises(unittest.SkipTest):
                    _require_native_toolchain(self, tools=("clang++", "valgrind"))
            with mock.patch("os.name", "nt"):
                with self.assertRaises(unittest.SkipTest):
                    _require_native_toolchain(self, tools=("clang++",))

        with mock.patch.dict(os.environ, {"WORKER_REQUIRE_TOOLCHAIN_TESTS": "1"}):
            with mock.patch("os.name", "posix"), mock.patch.object(
                shutil, "which", return_value=None
            ):
                with self.assertRaises(AssertionError):
                    _require_native_toolchain(self, tools=("clang++", "valgrind"))
            with mock.patch("os.name", "nt"):
                with self.assertRaises(AssertionError):
                    _require_native_toolchain(self, tools=("clang++",))

    def test_real_git_diff_extract_changed_lines_matches_coverage_fixture(self) -> None:
        if not shutil.which("git"):
            if _is_toolchain_required():
                self.fail("WORKER_REQUIRE_TOOLCHAIN_TESTS=1 but git is missing")
            self.skipTest("git binary not found")

        with tempfile.TemporaryDirectory(prefix="worker_git_diff_") as tmp:
            wt = Path(tmp).resolve()
            (wt / "src").mkdir(parents=True, exist_ok=True)
            (wt / "src" / "feature.h").write_text(
                "\n".join(
                    [
                        "#pragma once",
                        "#include <cstddef>",
                        "#include <cstdint>",
                        "int EvaluateFeature(const uint8_t* data, size_t size);",
                        "",
                    ]
                ),
                encoding="utf-8",
            )
            (wt / "src" / "feature.cpp").write_text(
                "\n".join(
                    [
                        '#include "feature.h"',
                        "",
                        "int EvaluateFeature(const uint8_t* data, size_t size) {",
                        "    if (size == 0) {",
                        "        return 0;",
                        "    }",
                        "    return 1;",
                        "}",
                        "",
                    ]
                ),
                encoding="utf-8",
            )
            _run_git_cmd(wt, ["init"])
            _run_git_cmd(wt, ["config", "user.name", "CI"])
            _run_git_cmd(wt, ["config", "user.email", "ci@example.invalid"])
            _run_git_cmd(wt, ["config", "commit.gpgsign", "false"])
            _run_git_cmd(wt, ["add", "."])
            _run_git_cmd(wt, ["commit", "-m", "base"])
            base_sha = _run_git_cmd(wt, ["rev-parse", "HEAD"])

            (wt / "src" / "feature.h").write_text(
                "\n".join(
                    [
                        "#pragma once",
                        "#include <cstddef>",
                        "#include <cstdint>",
                        "int EvaluateFeature(const uint8_t* data, size_t size);",
                        "int UnusedFeatureDecl(int x);",
                        "",
                    ]
                ),
                encoding="utf-8",
            )
            (wt / "src" / "feature.cpp").write_text(
                "\n".join(
                    [
                        '#include "feature.h"',
                        "",
                        "int EvaluateFeature(const uint8_t* data, size_t size) {",
                        "    if (size == 0) {",
                        "        return 0;",
                        "    }",
                        "    if (data[0] == 'H') {",
                        "        int acc = 10;",
                        "        acc += static_cast<int>(size);",
                        "        return acc;",
                        "    }",
                        "    if (data[0] == 'U' && size >= 2 && data[1] == 'N') {",
                        "        int cold = 99;",
                        "        cold += static_cast<int>(size);",
                        "        return cold;",
                        "    }",
                        "    return 1;",
                        "}",
                        "",
                    ]
                ),
                encoding="utf-8",
            )
            _run_git_cmd(wt, ["add", "src/feature.h", "src/feature.cpp"])
            _run_git_cmd(wt, ["commit", "-m", "head"])
            head_sha = _run_git_cmd(wt, ["rev-parse", "HEAD"])

            changed = mutation_runner.extract_diff_changed_lines(wt, base_sha, head_sha)
            self.assertEqual(set(changed.keys()), {"src/feature.cpp", "src/feature.h"})
            self.assertEqual(changed["src/feature.cpp"], set(range(7, 17)))
            self.assertEqual(changed["src/feature.h"], {5})

    def test_ci_workflow_wires_blocking_zero_skip_toolchain_job(self) -> None:
        repo_root = Path(__file__).resolve().parents[2]
        wf_path = repo_root / ".github" / "workflows" / "tests.yml"
        self.assertTrue(wf_path.is_file())
        wf_text = wf_path.read_text(encoding="utf-8")
        for needle in (
            "worker-toolchain-integration:",
            "WORKER_REQUIRE_TOOLCHAIN_TESTS: '1'",
            "test_toolchain_integration.py",
            "libc6-dbg",
            "libclang-rt-${CLANG_MAJOR}-dev",
            "systemtap-sdt-dev",
            "valgrind",
            "llvm-profdata --version",
            "llvm-cov --version",
            "/usr/bin/llvm-symbolizer --version",
            "if result.skipped:",
        ):
            self.assertIn(needle, wf_text, f"tests.yml missing expected toolchain CI clause: {needle!r}")


class TestClangSanitizerSuppressionsIntegration(_ToolchainTestMixin):
    """Area 1: Real Clang ASan/UBSan + inlined ClassName::MethodName suppression check."""

    def test_inlined_class_method_ubsan_suppression_g_passes_and_gline_fails(self) -> None:
        _require_native_toolchain(
            self,
            tools=("clang++", "ld.lld", "llvm-symbolizer"),
            clang_runtimes=("asan_ubsan", "fuzzer"),
        )

        with tempfile.TemporaryDirectory(prefix="worker_ubsan_supp_") as tmp:
            root = Path(tmp).resolve()
            cfg = _make_base_dynamic_config(root)
            wt = cfg.worktree_dir
            wt.mkdir(parents=True, exist_ok=True)
            _write_ubsan_suppressions(wt, "unsigned-integer-overflow:SuppressedMath::WrapSub\n")

            env = build_sanitizer_env(wt, cfg, detect_leaks=False)
            self.assertTrue(
                env.get("UBSAN_SYMBOLIZER_PATH"),
                "build_sanitizer_env must configure UBSAN_SYMBOLIZER_PATH when llvm-symbolizer is installed",
            )

            primary_defines = _extract_cmake_defines(
                build_primary_cmake_configure_cmd(wt, cfg.build_dir, cfg)
            )
            fuzz_defines = _extract_cmake_defines(
                build_fuzz_cmake_configure_cmd(wt, cfg.fuzz_build_dir, cfg)
            )

            primary_cpp = root / "ubsan_primary_fixture.cpp"
            primary_cpp.write_text(
                "\n".join(
                    [
                        "#include <cstdint>",
                        "",
                        "class SuppressedMath {",
                        "public:",
                        "    __attribute__((always_inline)) inline uint32_t WrapSub(uint32_t a, uint32_t b) const {",
                        "        return a - b;",
                        "    }",
                        "};",
                        "",
                        "static volatile uint32_t g_sink = 0;",
                        "",
                        "int main(int argc, char**) {",
                        "    SuppressedMath helper;",
                        "    uint32_t lhs = static_cast<uint32_t>(argc);",
                        "    uint32_t rhs = lhs + 5u;",
                        "    g_sink = helper.WrapSub(lhs, rhs);",
                        "    return g_sink == 0u ? 1 : 0;",
                        "}",
                        "",
                    ]
                ),
                encoding="utf-8",
            )

            def _compile_from_defines(
                defines: dict[str, str],
                src_path: Path,
                out_bin: Path,
                *,
                replace_g_with_gline: bool = False,
            ) -> None:
                rel_flags = shlex.split(defines["CMAKE_CXX_FLAGS_RELWITHDEBINFO"])
                self.assertIn("-g", rel_flags)
                if replace_g_with_gline:
                    rel_flags = ["-gline-tables-only" if tok == "-g" else tok for tok in rel_flags]
                    self.assertIn("-gline-tables-only", rel_flags)
                    self.assertNotIn("-g", rel_flags)
                cmd = [
                    defines["CMAKE_CXX_COMPILER"],
                    "-std=c++20",
                    *shlex.split(defines["CMAKE_CXX_FLAGS"]),
                    *rel_flags,
                    f"-fsanitize={defines['SANITIZERS']}",
                    *shlex.split(defines["CMAKE_EXE_LINKER_FLAGS"]),
                    str(src_path),
                    "-o",
                    str(out_bin),
                ]
                proc = subprocess.run(
                    cmd,
                    cwd=wt,
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=60.0,
                    check=False,
                )
                self.assertEqual(
                    proc.returncode,
                    0,
                    f"compile failed ({' '.join(cmd)}):\n{proc.stdout}\n{proc.stderr}",
                )

            # 1a. Primary builder flags (-O1 -g -fno-omit-frame-pointer): suppression MATCHES -> exit 0.
            primary_g_bin = root / "primary_g"
            _compile_from_defines(primary_defines, primary_cpp, primary_g_bin)
            run_g = subprocess.run(
                [str(primary_g_bin)],
                cwd=wt,
                env=env,
                capture_output=True,
                text=True,
                timeout=30.0,
                check=False,
            )
            self.assertEqual(
                run_g.returncode,
                0,
                f"Expected -g build to suppress SuppressedMath::WrapSub, got rc={run_g.returncode}:\n"
                f"{run_g.stdout}\n{run_g.stderr}",
            )

            # 1b. Negative control: same -g binary WITHOUT suppression must fail and symbolize ClassName::MethodName.
            empty_supp = root / "empty_ubsan.supp"
            empty_supp.write_text("# no suppressions\n", encoding="utf-8")
            env_unsupp = dict(env)
            env_unsupp["UBSAN_OPTIONS"] = (
                f"suppressions={empty_supp}:print_stacktrace=1:halt_on_error=1:report_error_type=1"
            )
            run_unsupp = subprocess.run(
                [str(primary_g_bin)],
                cwd=wt,
                env=env_unsupp,
                capture_output=True,
                text=True,
                timeout=30.0,
                check=False,
            )
            unsupp_out = f"{run_unsupp.stdout}\n{run_unsupp.stderr}"
            self.assertNotEqual(run_unsupp.returncode, 0, "Expected unsuppressed UBSan overflow to fail")
            self.assertIn("unsigned-integer-overflow", unsupp_out)
            self.assertIn("SuppressedMath::WrapSub", unsupp_out)

            # 1c. Regression proof: swapping -g -> -gline-tables-only breaks ClassName::MethodName suppression!
            primary_gline_bin = root / "primary_gline"
            _compile_from_defines(
                primary_defines,
                primary_cpp,
                primary_gline_bin,
                replace_g_with_gline=True,
            )
            run_gline = subprocess.run(
                [str(primary_gline_bin)],
                cwd=wt,
                env=env,
                capture_output=True,
                text=True,
                timeout=30.0,
                check=False,
            )
            gline_out = f"{run_gline.stdout}\n{run_gline.stderr}"
            self.assertNotEqual(
                run_gline.returncode,
                0,
                "Expected -gline-tables-only to omit ClassName:: DIEs on inlined method and fail suppression",
            )
            self.assertIn("unsigned-integer-overflow", gline_out)

            # 1d. Fuzz builder flags (build_fuzz_cmake_configure_cmd): -g passes, -gline-tables-only fails.
            fuzz_cpp = root / "ubsan_fuzz_fixture.cpp"
            fuzz_cpp.write_text(
                "\n".join(
                    [
                        "#include <cstddef>",
                        "#include <cstdint>",
                        "",
                        "class SuppressedMath {",
                        "public:",
                        "    __attribute__((always_inline)) inline uint32_t WrapSub(uint32_t a, uint32_t b) const {",
                        "        return a - b;",
                        "    }",
                        "};",
                        "",
                        "static volatile uint32_t g_fuzz_sink = 0;",
                        "",
                        'extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {',
                        "    SuppressedMath helper;",
                        "    uint32_t lhs = static_cast<uint32_t>(size & 1u);",
                        "    if (size > 0 && data[0] == 0x7F) {",
                        "        lhs += 1u;",
                        "    }",
                        "    g_fuzz_sink = helper.WrapSub(lhs, lhs + 5u);",
                        "    return 0;",
                        "}",
                        "",
                    ]
                ),
                encoding="utf-8",
            )
            fuzz_g_bin = root / "fuzz_g"
            _compile_from_defines(fuzz_defines, fuzz_cpp, fuzz_g_bin)
            run_fuzz_g = subprocess.run(
                [str(fuzz_g_bin), f"-artifact_prefix={root}/", "-runs=2"],
                cwd=wt,
                env=env,
                capture_output=True,
                text=True,
                timeout=30.0,
                check=False,
            )
            self.assertEqual(
                run_fuzz_g.returncode,
                0,
                f"Expected fuzz -g build to suppress SuppressedMath::WrapSub:\n"
                f"{run_fuzz_g.stdout}\n{run_fuzz_g.stderr}",
            )

            fuzz_gline_bin = root / "fuzz_gline"
            _compile_from_defines(
                fuzz_defines,
                fuzz_cpp,
                fuzz_gline_bin,
                replace_g_with_gline=True,
            )
            run_fuzz_gline = subprocess.run(
                [str(fuzz_gline_bin), f"-artifact_prefix={root}/", "-runs=2"],
                cwd=wt,
                env=env,
                capture_output=True,
                text=True,
                timeout=30.0,
                check=False,
            )
            fuzz_gline_out = f"{run_fuzz_gline.stdout}\n{run_fuzz_gline.stderr}"
            self.assertNotEqual(
                run_fuzz_gline.returncode,
                0,
                "Expected fuzz -gline-tables-only build to fail ClassName::MethodName suppression",
            )
            self.assertIn("unsigned-integer-overflow", fuzz_gline_out)

            # 1e. Verify real ASan detection under primary builder flags + build_sanitizer_env.
            asan_cpp = root / "asan_oob_fixture.cpp"
            asan_cpp.write_text(
                "\n".join(
                    [
                        "int main() {",
                        "    auto* buf = new char[4];",
                        "    volatile char* vp = buf;",
                        "    vp[16] = 1;",
                        "    delete[] buf;",
                        "    return 0;",
                        "}",
                        "",
                    ]
                ),
                encoding="utf-8",
            )
            asan_bin = root / "asan_oob"
            _compile_from_defines(primary_defines, asan_cpp, asan_bin)
            run_asan = subprocess.run(
                [str(asan_bin)],
                cwd=wt,
                env=env,
                capture_output=True,
                text=True,
                timeout=30.0,
                check=False,
            )
            asan_out = f"{run_asan.stdout}\n{run_asan.stderr}"
            self.assertNotEqual(run_asan.returncode, 0)
            self.assertIn("AddressSanitizer", asan_out)
            self.assertIn("heap-buffer-overflow", asan_out)


class TestDeepFuzzToolchainIntegration(_ToolchainTestMixin):
    """Area 2: Real run_deep_fuzz() against real compiled libFuzzer + standalone binaries."""

    def test_run_deep_fuzz_merge_staged_symlinks_standalone_replay_and_crash_minimization(
        self,
    ) -> None:
        _require_native_toolchain(
            self,
            tools=("clang++", "ld.lld", "llvm-symbolizer"),
            clang_runtimes=("asan_ubsan", "fuzzer"),
        )

        with tempfile.TemporaryDirectory(prefix="worker_deep_fuzz_") as tmp:
            root = Path(tmp).resolve()
            cfg = _make_base_dynamic_config(root)
            wt = cfg.worktree_dir
            wt.mkdir(parents=True, exist_ok=True)
            # Match Bitcoin Core's test/sanitizer_suppressions/ubsan libstdc++ rules so
            # -fsanitize=integer does not false-positive inside /usr/include/c++/ templates.
            _write_ubsan_suppressions(wt, _LIBSTDCXX_UBSAN_SUPPRESSIONS)
            (cfg.fuzz_build_dir / "bin").mkdir(parents=True, exist_ok=True)
            (cfg.build_dir / "bin").mkdir(parents=True, exist_ok=True)
            (cfg.fuzz_corpora_dir / "fuzz_dicts").mkdir(parents=True, exist_ok=True)

            shared_hdr = root / "mini_targets.h"
            shared_hdr.write_text(
                "\n".join(
                    [
                        "#pragma once",
                        "#include <cstddef>",
                        "#include <cstdint>",
                        "#include <string_view>",
                        "",
                        "inline volatile uint32_t g_clean_sink = 0;",
                        "",
                        "inline void RunMiniTarget(std::string_view target, const uint8_t* data, size_t size) {",
                        '    if (target == "clean_target") {',
                        "        if (size == 0) {",
                        "            g_clean_sink = g_clean_sink ^ 1u;",
                        "            return;",
                        "        }",
                        "        if (data[0] == 'X') {",
                        "            g_clean_sink = g_clean_sink ^ 2u;",
                        "            if (size >= 2 && data[1] == '1') {",
                        "                g_clean_sink = g_clean_sink ^ 4u;",
                        "            }",
                        "        } else if (data[0] == 'Y') {",
                        "            g_clean_sink = g_clean_sink ^ 8u;",
                        "            if (size >= 3 && data[1] == '2' && data[2] == '3') {",
                        "                g_clean_sink = g_clean_sink ^ 16u;",
                        "            }",
                        "        } else if (data[0] == 'Z') {",
                        "            g_clean_sink = g_clean_sink ^ 32u;",
                        "        } else {",
                        "            g_clean_sink = g_clean_sink ^ static_cast<uint32_t>(data[0]);",
                        "        }",
                        '    } else if (target == "crash_target") {',
                        "        for (size_t i = 0; i < size; ++i) {",
                        "            if (data[i] == '!') {",
                        "                auto* buf = new char[4];",
                        "                buf[0] = 'a';",
                        "                volatile char* vp = buf;",
                        "                vp[16] = '!';",
                        "                delete[] buf;",
                        "                return;",
                        "            }",
                        "        }",
                        "    }",
                        "}",
                        "",
                    ]
                ),
                encoding="utf-8",
            )

            libfuzzer_cpp = root / "libfuzzer_driver.cpp"
            libfuzzer_cpp.write_text(
                "\n".join(
                    [
                        '#include "mini_targets.h"',
                        "#include <cstdio>",
                        "#include <cstdlib>",
                        "#include <cstring>",
                        "#include <string>",
                        "",
                        "static std::string g_target;",
                        "",
                        'extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv) {',
                        '    if (std::getenv("PRINT_ALL_FUZZ_TARGETS_AND_ABORT")) {',
                        '        std::puts("clean_target");',
                        '        std::puts("crash_target");',
                        "        std::fflush(stdout);",
                        "        std::_Exit(0);",
                        "    }",
                        '    if (argc && argv && *argc > 1 && std::strcmp((*argv)[1], "--help") == 0) {',
                        "        std::exit(0);",
                        "    }",
                        '    const char* t = std::getenv("FUZZ");',
                        "    if (!t || !*t) {",
                        '        std::fprintf(stderr, "FUZZ env var required\\n");',
                        "        std::exit(1);",
                        "    }",
                        "    g_target = t;",
                        "    return 0;",
                        "}",
                        "",
                        'extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {',
                        "    RunMiniTarget(g_target, data, size);",
                        "    return 0;",
                        "}",
                        "",
                    ]
                ),
                encoding="utf-8",
            )

            standalone_cpp = root / "standalone_driver.cpp"
            standalone_cpp.write_text(
                "\n".join(
                    [
                        '#include "mini_targets.h"',
                        "#include <cstdio>",
                        "#include <cstdlib>",
                        "#include <string>",
                        "#include <vector>",
                        "",
                        "int main(int argc, char** argv) {",
                        '    const char* t = std::getenv("FUZZ");',
                        "    if (!t || !*t) {",
                        '        std::fprintf(stderr, "FUZZ env var required\\n");',
                        "        return 1;",
                        "    }",
                        "    if (argc < 2) {",
                        '        std::fprintf(stderr, "At least one seed file required\\n");',
                        "        return 2;",
                        "    }",
                        '    std::string log_path = std::string(argv[0]) + ".replayed.log";',
                        '    std::FILE* log_fp = std::fopen(log_path.c_str(), "wb");',
                        "    if (!log_fp) {",
                        '        std::fprintf(stderr, "Failed to open replay log\\n");',
                        "        return 4;",
                        "    }",
                        "    for (int i = 1; i < argc; ++i) {",
                        '        std::FILE* fp = std::fopen(argv[i], "rb");',
                        "        if (!fp) {",
                        '            std::fprintf(stderr, "Failed to open seed: %s\\n", argv[i]);',
                        "            std::fclose(log_fp);",
                        "            return 3;",
                        "        }",
                        "        std::vector<uint8_t> buf;",
                        "        uint8_t chunk[4096];",
                        "        size_t n = 0;",
                        "        while ((n = std::fread(chunk, 1, sizeof(chunk), fp)) > 0) {",
                        "            buf.insert(buf.end(), chunk, chunk + n);",
                        "        }",
                        "        std::fclose(fp);",
                        "        RunMiniTarget(t, buf.data(), buf.size());",
                        '        std::fprintf(log_fp, "%s\\n", argv[i]);',
                        "    }",
                        "    std::fclose(log_fp);",
                        "    return 0;",
                        "}",
                        "",
                    ]
                ),
                encoding="utf-8",
            )

            fuzz_defines = _extract_cmake_defines(
                build_fuzz_cmake_configure_cmd(wt, cfg.fuzz_build_dir, cfg)
            )
            primary_defines = _extract_cmake_defines(
                build_primary_cmake_configure_cmd(wt, cfg.build_dir, cfg)
            )

            fuzz_bin = cfg.fuzz_build_dir / "bin" / "fuzz"
            primary_fuzz_bin = cfg.build_dir / "bin" / "fuzz"

            for defines, src_cpp, out_bin in (
                (fuzz_defines, libfuzzer_cpp, fuzz_bin),
                (primary_defines, standalone_cpp, primary_fuzz_bin),
            ):
                compile_cmd = [
                    defines["CMAKE_CXX_COMPILER"],
                    "-std=c++20",
                    f"-I{root}",
                    *shlex.split(defines["CMAKE_CXX_FLAGS"]),
                    *shlex.split(defines["CMAKE_CXX_FLAGS_RELWITHDEBINFO"]),
                    f"-fsanitize={defines['SANITIZERS']}",
                    *shlex.split(defines["CMAKE_EXE_LINKER_FLAGS"]),
                    str(src_cpp),
                    "-o",
                    str(out_bin),
                ]
                proc = subprocess.run(
                    compile_cmd,
                    cwd=wt,
                    capture_output=True,
                    text=True,
                    timeout=60.0,
                    check=False,
                )
                self.assertEqual(
                    proc.returncode,
                    0,
                    f"failed to compile {out_bin.name}:\n{proc.stdout}\n{proc.stderr}",
                )

            # --- Subtest A: clean_target with >1000 seeds (staged Linux symlinks), dict, merge, standalone replay ---
            clean_seed_dir = cfg.fuzz_corpora_dir / "fuzz_corpora" / "clean_target"
            clean_seed_dir.mkdir(parents=True, exist_ok=True)
            for idx in range(1005):
                (clean_seed_dir / f"seed_{idx:04d}").write_bytes(f"S{idx:04d}".encode("ascii"))

            # Plant an untrusted symlink pointing OUTSIDE trusted corpus roots; must NEVER be replayed.
            outside_secret = root / "outside_secret.bin"
            outside_secret.write_bytes(b"SECRET_OUTSIDE_FILE")
            (clean_seed_dir / "0000_untrusted_link").symlink_to(outside_secret)

            (cfg.fuzz_corpora_dir / "fuzz_dicts" / "clean_target.dict").write_text(
                '"X1"\n"Y23"\n"Z"\n',
                encoding="utf-8",
            )

            clean_disc_dir = cfg.fuzz_discovered_dir / "clean_target"
            clean_disc_dir.mkdir(parents=True, exist_ok=True)
            (clean_disc_dir / "disc_0").write_bytes(b"S9998")
            (clean_disc_dir / "disc_1").write_bytes(b"S9999")
            (clean_disc_dir / "crash_preserved").write_bytes(b"KEEP_ME_CRASH_ARTIFACT")

            corpora_lock = threading.Lock()
            clean_res, clean_to = run_deep_fuzz(
                wt,
                ["clean_target"],
                seconds_per_target=2,
                head_sha="a" * 40,
                fuzz_bin=fuzz_bin,
                config=cfg,
                job_id="deepclean1",
                deadline=time.monotonic() + 120.0,
                corpora_lock=corpora_lock,
            )

            self.assertFalse(clean_to)
            self.assertTrue(clean_res["ran"])
            self.assertTrue(clean_res["ok"], f"run_deep_fuzz clean_target failed: {clean_res}")
            self.assertFalse(clean_res["timed_out"])
            self.assertFalse(clean_res["oom_guarded"])
            self.assertTrue(clean_res["nondeterminism_ok"], clean_res.get("nondeterminism_tail"))
            self.assertFalse(clean_res["nondeterminism_timed_out"])

            self.assertEqual(len(clean_res["results"]), 1)
            t_res = clean_res["results"][0]
            self.assertTrue(t_res["ok"])
            self.assertTrue(t_res["seeded_corpus"])
            self.assertTrue(t_res["used_dict"])
            self.assertGreaterEqual(t_res["replay_runs"], 1000)
            self.assertGreater(t_res["runs"], 0)
            self.assertGreaterEqual(
                t_res["new_seeds_merged"],
                1,
                "Expected real libFuzzer -merge=1 -set_cover_merge=1 to merge newly discovered seeds",
            )
            self.assertEqual(len(t_res["new_seed_files"]), t_res["new_seeds_merged"])
            for fname in t_res["new_seed_files"]:
                self.assertTrue((clean_disc_dir / fname).is_file())
            self.assertEqual(
                (clean_disc_dir / "crash_preserved").read_bytes(),
                b"KEEP_ME_CRASH_ARTIFACT",
            )

            # Verify standalone primary binary ACTUALLY replayed resolved seeds from staged Linux symlinks!
            replayed_log = Path(f"{primary_fuzz_bin}.replayed.log")
            self.assertTrue(replayed_log.is_file(), "Standalone primary fuzz binary was never invoked")
            raw_replayed_paths = [
                Path(line.strip())
                for line in replayed_log.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            replayed_paths = [p.resolve() for p in raw_replayed_paths]
            self.assertGreater(len(replayed_paths), 0)
            self.assertTrue(
                any(p.is_relative_to(clean_seed_dir.resolve()) for p in raw_replayed_paths),
                "Standalone replay missed pre-resolved staged Linux symlink seeds from fuzz_corpora (e76e760 regression)",
            )
            self.assertFalse(
                any("nondet_fallback" in str(p) for p in raw_replayed_paths),
                "Standalone replay fell back to synthetic seed0 instead of using staged corpus",
            )
            self.assertNotIn(outside_secret.resolve(), replayed_paths)
            self.assertNotIn((clean_disc_dir / "crash_preserved").resolve(), replayed_paths)

            # --- Subtest B: Real set-cover corpus compaction via _compact_discovered_corpus ---
            compact_dir = cfg.fuzz_discovered_dir / "compact_clean"
            compact_dir.mkdir(parents=True, exist_ok=True)
            for idx in range(25):
                (compact_dir / f"dup_{idx:03d}").write_bytes(f"S{idx:03d}".encode("ascii"))
            (compact_dir / "crash_keep").write_bytes(b"KEEP_CRASH")
            compact_env = build_sanitizer_env(wt, cfg, detect_leaks=False)
            compact_env["FUZZ"] = "clean_target"
            cfg.tmp_dir.mkdir(parents=True, exist_ok=True)
            before_n, after_n = _compact_discovered_corpus(
                fuzz_bin,
                compact_dir,
                wt,
                compact_env,
                target="clean_target",
                tmp_parent=cfg.tmp_dir,
                timeout_s=30.0,
                max_files=5,
            )
            self.assertEqual(before_n, 25)
            self.assertGreater(after_n, 0)
            self.assertLess(after_n, 10, f"Expected set-cover merge to compact 25 redundant seeds, got {after_n}")
            self.assertEqual((compact_dir / "crash_keep").read_bytes(), b"KEEP_CRASH")

            # --- Subtest C: Real crash reproduction + -minimize_crash=1 + private crash persistence ---
            crash_seed_dir = cfg.fuzz_corpora_dir / "fuzz_corpora" / "crash_target"
            crash_seed_dir.mkdir(parents=True, exist_ok=True)
            raw_crash_seed = b"A" * 64 + b"!" + b"Z" * 63
            self.assertEqual(len(raw_crash_seed), 128)
            (crash_seed_dir / "seed_crash").write_bytes(raw_crash_seed)

            crash_res, crash_to = run_deep_fuzz(
                wt,
                ["crash_target"],
                seconds_per_target=2,
                head_sha="b" * 40,
                fuzz_bin=fuzz_bin,
                config=cfg,
                job_id="deepcrash1",
                deadline=time.monotonic() + 120.0,
                corpora_lock=corpora_lock,
            )

            self.assertFalse(crash_to)
            self.assertTrue(crash_res["ran"])
            self.assertFalse(crash_res["ok"])
            self.assertFalse(crash_res["timed_out"])
            self.assertFalse(crash_res["oom_guarded"])

            c_res = crash_res["results"][0]
            self.assertFalse(c_res["ok"])
            self.assertIn("AddressSanitizer", c_res["failure_tail"])
            repro = c_res["minimized_reproducer"]
            self.assertTrue(repro["reproduced"], f"Expected crash reproduction: {c_res}")
            self.assertGreaterEqual(repro["size_bytes"], 1)
            self.assertLess(
                repro["size_bytes"],
                len(raw_crash_seed),
                f"Expected -minimize_crash=1 to shrink 128-byte crash seed, got {repro['size_bytes']} bytes",
            )
            self.assertTrue(repro["base64_payload"])
            decoded_payload = base64.b64decode(repro["base64_payload"])
            self.assertEqual(len(decoded_payload), repro["size_bytes"])
            self.assertIn(b"!", decoded_payload)

            saved_art = Path(repro["artifact_path"])
            self.assertTrue(saved_art.is_file())
            self.assertEqual(saved_art.read_bytes(), decoded_payload)

            crashes_listing = list_private_crashes(cfg.fuzz_crashes_dir)
            self.assertEqual(crashes_listing["count"], 1)
            crash_rec = crashes_listing["crashes"][0]
            self.assertEqual(crash_rec["target"], "crash_target")
            self.assertTrue(crash_rec["reproduced"])
            self.assertEqual(crash_rec["size_bytes"], repro["size_bytes"])

            # Re-execute minimized artifact directly against fuzz_bin to confirm it still triggers ASan.
            repro_env = build_sanitizer_env(wt, cfg, detect_leaks=False)
            repro_env["FUZZ"] = "crash_target"
            repro_proc = subprocess.run(
                [str(fuzz_bin), str(saved_art)],
                cwd=wt,
                env=repro_env,
                capture_output=True,
                text=True,
                timeout=30.0,
                check=False,
            )
            self.assertNotEqual(repro_proc.returncode, 0)
            self.assertIn("AddressSanitizer", f"{repro_proc.stdout}\n{repro_proc.stderr}")


class TestFuzzCoverageToolchainIntegration(_ToolchainTestMixin):
    """Area 3: Real run_fuzz_coverage() against real git diff + llvm-profdata + llvm-cov export."""

    def test_run_fuzz_coverage_end_to_end_real_git_diff_and_llvm_cov(self) -> None:
        _require_native_toolchain(
            self,
            tools=(
                "clang",
                "clang++",
                "ld.lld",
                "cmake",
                "ninja",
                "ccache",
                "llvm-profdata",
                "llvm-cov",
                "git",
            ),
            clang_runtimes=("profile",),
        )

        with tempfile.TemporaryDirectory(prefix="worker_cov_e2e_") as tmp:
            root = Path(tmp).resolve()
            cfg = _make_base_dynamic_config(root)
            wt = cfg.worktree_dir
            (wt / "src" / "test" / "fuzz").mkdir(parents=True, exist_ok=True)
            _write_ubsan_suppressions(wt)

            (wt / "CMakeLists.txt").write_text(
                "\n".join(
                    [
                        "cmake_minimum_required(VERSION 3.16)",
                        "project(mini_fuzz_cov LANGUAGES C CXX)",
                        "set(CMAKE_CXX_STANDARD 17)",
                        'set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")',
                        "add_executable(fuzz src/feature.cpp src/test/fuzz/driver.cpp)",
                        "",
                    ]
                ),
                encoding="utf-8",
            )
            (wt / "src" / "feature.h").write_text(
                "\n".join(
                    [
                        "#pragma once",
                        "#include <cstddef>",
                        "#include <cstdint>",
                        "int EvaluateFeature(const uint8_t* data, size_t size);",
                        "",
                    ]
                ),
                encoding="utf-8",
            )
            (wt / "src" / "feature.cpp").write_text(
                "\n".join(
                    [
                        '#include "feature.h"',
                        "",
                        "int EvaluateFeature(const uint8_t* data, size_t size) {",
                        "    if (size == 0) {",
                        "        return 0;",
                        "    }",
                        "    return 1;",
                        "}",
                        "",
                    ]
                ),
                encoding="utf-8",
            )
            (wt / "src" / "test" / "fuzz" / "driver.cpp").write_text(
                "\n".join(
                    [
                        '#include "../../feature.h"',
                        "#include <cstddef>",
                        "#include <cstdint>",
                        "#include <cstdio>",
                        "#include <cstdlib>",
                        "#include <filesystem>",
                        "#include <string>",
                        "#include <vector>",
                        "",
                        "static volatile int g_sink = 0;",
                        "",
                        "static int UnrelatedPath(const uint8_t* data, size_t size) {",
                        "    return size > 0 ? static_cast<int>(data[0]) : 0;",
                        "}",
                        "",
                        "static void RunOneFile(const std::string& target, const std::filesystem::path& p) {",
                        '    std::FILE* fp = std::fopen(p.string().c_str(), "rb");',
                        "    if (!fp) {",
                        "        return;",
                        "    }",
                        "    std::vector<uint8_t> buf;",
                        "    uint8_t chunk[4096];",
                        "    size_t n = 0;",
                        "    while ((n = std::fread(chunk, 1, sizeof(chunk), fp)) > 0) {",
                        "        buf.insert(buf.end(), chunk, chunk + n);",
                        "    }",
                        "    std::fclose(fp);",
                        '    if (target == "reach_target") {',
                        "        g_sink = EvaluateFeature(buf.data(), buf.size());",
                        '    } else if (target == "unreach_target") {',
                        "        g_sink = UnrelatedPath(buf.data(), buf.size());",
                        "    }",
                        "}",
                        "",
                        "int main(int argc, char** argv) {",
                        '    if (std::getenv("PRINT_ALL_FUZZ_TARGETS_AND_ABORT")) {',
                        '        std::puts("reach_target");',
                        '        std::puts("unreach_target");',
                        "        std::fflush(stdout);",
                        "        std::_Exit(0);",
                        "    }",
                        '    const char* t = std::getenv("FUZZ");',
                        "    if (!t || !*t) {",
                        "        return 1;",
                        "    }",
                        "    std::string target(t);",
                        "    for (int i = 1; i < argc; ++i) {",
                        "        std::filesystem::path arg(argv[i]);",
                        "        if (std::filesystem::is_directory(arg)) {",
                        "            for (const auto& entry : std::filesystem::directory_iterator(arg)) {",
                        "                if (std::filesystem::is_regular_file(entry.path())) {",
                        "                    RunOneFile(target, entry.path());",
                        "                }",
                        "            }",
                        "        } else if (std::filesystem::is_regular_file(arg)) {",
                        "            RunOneFile(target, arg);",
                        "        }",
                        "    }",
                        "    return 0;",
                        "}",
                        "",
                    ]
                ),
                encoding="utf-8",
            )

            # Initialize a real git repo and create base_sha -> head_sha diff in src/feature.cpp.
            _run_git_cmd(wt, ["init"])
            _run_git_cmd(wt, ["config", "user.name", "CI"])
            _run_git_cmd(wt, ["config", "user.email", "ci@example.invalid"])
            _run_git_cmd(wt, ["config", "commit.gpgsign", "false"])
            _run_git_cmd(wt, ["add", "."])
            _run_git_cmd(wt, ["commit", "-m", "base"])
            base_sha = _run_git_cmd(wt, ["rev-parse", "HEAD"])

            # Modify src/feature.cpp (two distinct branches) AND declaration-only src/feature.h
            # (no executable lines -> exercises real llvm-cov export unmapped-file stderr warning
            # recovery via _parse_llvm_cov_json / fallback):
            # - src/feature.cpp lines 7..11 (body 8..10): 'H' branch (covered by seed "Hello")
            # - src/feature.cpp lines 12..16 (body 13..15): 'U'/'N' branch (covered after refresh)
            (wt / "src" / "feature.h").write_text(
                "\n".join(
                    [
                        "#pragma once",
                        "#include <cstddef>",
                        "#include <cstdint>",
                        "int EvaluateFeature(const uint8_t* data, size_t size);",
                        "int UnusedFeatureDecl(int x);",
                        "",
                    ]
                ),
                encoding="utf-8",
            )
            (wt / "src" / "feature.cpp").write_text(
                "\n".join(
                    [
                        '#include "feature.h"',
                        "",
                        "int EvaluateFeature(const uint8_t* data, size_t size) {",
                        "    if (size == 0) {",
                        "        return 0;",
                        "    }",
                        "    if (data[0] == 'H') {",
                        "        int acc = 10;",
                        "        acc += static_cast<int>(size);",
                        "        return acc;",
                        "    }",
                        "    if (data[0] == 'U' && size >= 2 && data[1] == 'N') {",
                        "        int cold = 99;",
                        "        cold += static_cast<int>(size);",
                        "        return cold;",
                        "    }",
                        "    return 1;",
                        "}",
                        "",
                    ]
                ),
                encoding="utf-8",
            )
            _run_git_cmd(wt, ["add", "src/feature.h", "src/feature.cpp"])
            _run_git_cmd(wt, ["commit", "-m", "add feature branches and header decl"])
            head_sha = _run_git_cmd(wt, ["rev-parse", "HEAD"])

            changed_lines_by_file = mutation_runner.extract_diff_changed_lines(
                wt,
                base_sha,
                head_sha,
            )
            self.assertEqual(set(changed_lines_by_file.keys()), {"src/feature.cpp", "src/feature.h"})
            hot_lines = {8, 9, 10}
            cold_lines = {13, 14, 15}
            self.assertTrue(hot_lines.issubset(changed_lines_by_file["src/feature.cpp"]))
            self.assertTrue(cold_lines.issubset(changed_lines_by_file["src/feature.cpp"]))
            self.assertEqual(changed_lines_by_file["src/feature.h"], {5})

            # Prepare local qa-assets corpora & empty fuzz_dicts so no network fetch occurs.
            (cfg.fuzz_corpora_dir / "fuzz_dicts").mkdir(parents=True, exist_ok=True)
            reach_seeds = cfg.fuzz_corpora_dir / "fuzz_corpora" / "reach_target"
            unreach_seeds = cfg.fuzz_corpora_dir / "fuzz_corpora" / "unreach_target"
            reach_seeds.mkdir(parents=True, exist_ok=True)
            unreach_seeds.mkdir(parents=True, exist_ok=True)
            (reach_seeds / "seed_hello").write_bytes(b"Hello")
            (unreach_seeds / "seed_other").write_bytes(b"Other")

            cov_res, cov_lines, cov_to = run_fuzz_coverage(
                wt,
                ["reach_target", "unreach_target"],
                changed_lines_by_file,
                cfg,
                job_id="covreal1",
                deadline=time.monotonic() + 180.0,
                corpora_lock=threading.Lock(),
                reachability_files=["src/feature.cpp", "src/feature.h"],
                skip_build=False,
            )

            self.assertFalse(cov_to)
            self.assertTrue(cov_res["ran"], f"fuzz_coverage did not run: {cov_res}")
            self.assertTrue(cov_res["ok"])
            self.assertEqual(cov_res["error"], "")
            self.assertTrue(cov_res["prefilter_complete"])
            self.assertEqual(cov_res["targets_reaching_changed_files"], ["reach_target"])
            self.assertEqual(cov_res["targets_filtered_out"], ["unreach_target"])
            self.assertGreater(cov_res["target_hits"]["reach_target"], 0)
            self.assertEqual(cov_res["target_hits"]["unreach_target"], 0)

            expected_total_lines = len(changed_lines_by_file["src/feature.cpp"]) + len(
                changed_lines_by_file["src/feature.h"]
            )
            self.assertEqual(cov_res["changed_lines_total"], expected_total_lines)
            self.assertGreater(cov_res["changed_lines_covered"], 0)
            self.assertLess(cov_res["changed_lines_covered"], cov_res["changed_lines_total"])
            self.assertGreater(cov_res["coverage_pct"], 0.0)
            self.assertLess(cov_res["coverage_pct"], 100.0)

            feature_cov = cov_lines.get("src/feature.cpp", set())
            self.assertTrue(
                hot_lines.issubset(feature_cov),
                f"Expected hot branch lines {hot_lines} covered, got {sorted(feature_cov)}",
            )
            self.assertTrue(
                cold_lines.isdisjoint(feature_cov),
                f"Expected cold branch lines {cold_lines} uncovered, got {sorted(feature_cov)}",
            )
            uncovered_map = {
                h["file"]: set(h["lines"]) for h in cov_res["uncovered_hunks"]
            }
            self.assertTrue(cold_lines.issubset(uncovered_map.get("src/feature.cpp", set())))

            # Add a discovered seed hitting the 'U'/'N' branch and refresh with skip_build=True.
            disc_reach = cfg.fuzz_discovered_dir / "reach_target"
            disc_reach.mkdir(parents=True, exist_ok=True)
            (disc_reach / "seed_un").write_bytes(b"UNCOVERED")

            cov_res2, cov_lines2, cov_to2 = run_fuzz_coverage(
                wt,
                ["reach_target"],
                changed_lines_by_file,
                cfg,
                job_id="covreal2",
                deadline=time.monotonic() + 120.0,
                corpora_lock=threading.Lock(),
                skip_build=True,
            )
            self.assertFalse(cov_to2)
            self.assertTrue(cov_res2["ran"])
            self.assertEqual(cov_res2["error"], "")
            self.assertGreater(cov_res2["changed_lines_covered"], cov_res["changed_lines_covered"])
            self.assertGreater(cov_res2["coverage_pct"], cov_res["coverage_pct"])
            self.assertTrue(cold_lines.issubset(cov_lines2.get("src/feature.cpp", set())))


class TestValgrindFuzzToolchainIntegration(_ToolchainTestMixin):
    """Area 4: Real run_valgrind_fuzz() clean pass + real uninitialized-memory detection."""

    def test_run_valgrind_fuzz_clean_pass_and_uninitialized_memory_detection(self) -> None:
        _require_native_toolchain(
            self,
            tools=("clang", "clang++", "ld.lld", "cmake", "ninja", "ccache", "valgrind"),
        )

        with tempfile.TemporaryDirectory(prefix="worker_vg_e2e_") as tmp:
            root = Path(tmp).resolve()
            cfg = _make_base_dynamic_config(root)
            wt = cfg.worktree_dir
            (wt / "src" / "test" / "fuzz").mkdir(parents=True, exist_ok=True)
            _write_ubsan_suppressions(wt)

            (wt / "CMakeLists.txt").write_text(
                "\n".join(
                    [
                        "cmake_minimum_required(VERSION 3.16)",
                        "project(mini_vg_fuzz LANGUAGES C CXX)",
                        "set(CMAKE_CXX_STANDARD 17)",
                        'set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")',
                        "add_executable(fuzz src/test/fuzz/vg_driver.cpp)",
                        "",
                    ]
                ),
                encoding="utf-8",
            )
            (wt / "src" / "test" / "fuzz" / "vg_driver.cpp").write_text(
                "\n".join(
                    [
                        "#include <cstddef>",
                        "#include <cstdint>",
                        "#include <cstdio>",
                        "#include <cstdlib>",
                        "#include <filesystem>",
                        "#include <string>",
                        "#include <vector>",
                        "",
                        "static unsigned char* volatile g_vg_escape = nullptr;",
                        "static volatile int g_vg_sink = 0;",
                        "",
                        "__attribute__((noinline)) static void RecordBranchHit(int code) {",
                        "    g_vg_sink = code;",
                        "    std::fflush(stdout);",
                        "}",
                        "",
                        "__attribute__((noinline)) int CheckHeapByte(bool init_byte, uint8_t val) {",
                        "    auto* buf = static_cast<unsigned char*>(std::malloc(32));",
                        "    if (!buf) {",
                        "        return 0;",
                        "    }",
                        "    g_vg_escape = buf;",
                        "    unsigned char* p = g_vg_escape;",
                        "    if (init_byte) {",
                        "        p[0] = val;",
                        "    }",
                        "    if (p[0] == 0x5A) {",
                        "        RecordBranchHit(1);",
                        "    } else {",
                        "        g_vg_sink = 2;",
                        "    }",
                        "    std::free(p);",
                        "    g_vg_escape = nullptr;",
                        "    return g_vg_sink;",
                        "}",
                        "",
                        "static void RunSeed(const std::string& target, const std::filesystem::path& p) {",
                        '    std::FILE* fp = std::fopen(p.string().c_str(), "rb");',
                        "    if (!fp) {",
                        "        return;",
                        "    }",
                        "    std::vector<uint8_t> buf;",
                        "    uint8_t chunk[4096];",
                        "    size_t n = 0;",
                        "    while ((n = std::fread(chunk, 1, sizeof(chunk), fp)) > 0) {",
                        "        buf.insert(buf.end(), chunk, chunk + n);",
                        "    }",
                        "    std::fclose(fp);",
                        "    uint8_t first = buf.empty() ? 0 : buf[0];",
                        '    if (target == "vg_clean") {',
                        "        CheckHeapByte(true, first);",
                        '    } else if (target == "vg_uninit") {',
                        "        bool should_init = !(buf.size() > 0 && buf[0] == 'U');",
                        "        CheckHeapByte(should_init, first);",
                        "    }",
                        "}",
                        "",
                        "int main(int argc, char** argv) {",
                        '    if (std::getenv("PRINT_ALL_FUZZ_TARGETS_AND_ABORT")) {',
                        '        std::puts("vg_clean");',
                        '        std::puts("vg_uninit");',
                        "        std::fflush(stdout);",
                        "        return 0;",
                        "    }",
                        '    const char* t = std::getenv("FUZZ");',
                        "    if (!t || !*t) {",
                        "        return 1;",
                        "    }",
                        "    std::string target(t);",
                        "    for (int i = 1; i < argc; ++i) {",
                        "        std::filesystem::path arg(argv[i]);",
                        "        if (std::filesystem::is_directory(arg)) {",
                        "            for (const auto& entry : std::filesystem::directory_iterator(arg)) {",
                        "                if (std::filesystem::is_regular_file(entry.path())) {",
                        "                    RunSeed(target, entry.path());",
                        "                }",
                        "            }",
                        "        } else if (std::filesystem::is_regular_file(arg)) {",
                        "            RunSeed(target, arg);",
                        "        }",
                        "    }",
                        "    return 0;",
                        "}",
                        "",
                    ]
                ),
                encoding="utf-8",
            )

            (cfg.fuzz_corpora_dir / "fuzz_dicts").mkdir(parents=True, exist_ok=True)
            vg_clean_seeds = cfg.fuzz_corpora_dir / "fuzz_corpora" / "vg_clean"
            vg_clean_seeds.mkdir(parents=True, exist_ok=True)
            (vg_clean_seeds / "seed_ok").write_bytes(b"CLEAN_SEED")

            corpora_lock = threading.Lock()
            clean_res, clean_to = run_valgrind_fuzz(
                wt,
                ["vg_clean"],
                cfg,
                job_id="vgclean1",
                deadline=time.monotonic() + 180.0,
                corpora_lock=corpora_lock,
            )

            self.assertFalse(clean_to)
            self.assertTrue(clean_res["ran"])
            self.assertTrue(clean_res["ok"], f"Expected vg_clean Valgrind pass: {clean_res}")
            self.assertFalse(clean_res["timed_out"])
            self.assertFalse(clean_res["oom_guarded"])
            self.assertEqual(len(clean_res["results"]), 1)
            self.assertTrue(clean_res["results"][0]["ok"])
            self.assertEqual(clean_res["results"][0]["seeds_checked"], 1)
            self.assertEqual(clean_res["results"][0]["failure_tail"], "")

            # Now test real uninitialized-memory detection via new_seeds_by_target mode.
            vg_uninit_disc = cfg.fuzz_discovered_dir / "vg_uninit"
            vg_uninit_disc.mkdir(parents=True, exist_ok=True)
            (vg_uninit_disc / "trigger_uninit").write_bytes(b"UNINIT_TRIGGER")

            uninit_res, uninit_to = run_valgrind_fuzz(
                wt,
                ["vg_uninit"],
                cfg,
                job_id="vguninit1",
                deadline=time.monotonic() + 180.0,
                corpora_lock=corpora_lock,
                new_seeds_by_target={"vg_uninit": ["trigger_uninit"]},
            )

            self.assertFalse(uninit_to)
            self.assertTrue(uninit_res["ran"])
            self.assertFalse(uninit_res["ok"], "Expected Valgrind to detect uninitialized heap read")
            self.assertFalse(uninit_res["timed_out"])
            self.assertFalse(uninit_res["oom_guarded"])
            self.assertTrue(uninit_res["new_seeds_only"])
            self.assertEqual(len(uninit_res["results"]), 1)
            u_item = uninit_res["results"][0]
            self.assertEqual(u_item["target"], "vg_uninit")
            self.assertFalse(u_item["ok"])
            self.assertEqual(u_item["seeds_checked"], 1)
            tail_low = u_item["failure_tail"].lower()
            self.assertTrue(
                "uninitialised" in tail_low or "uninitialized" in tail_low,
                f"Expected Valgrind uninitialized value diagnostic, got:\n{u_item['failure_tail']}",
            )
            self.assertIn("CheckHeapByte", u_item["failure_tail"])


class TestHealthScaleAndConcurrency(unittest.TestCase):
    """Area 5: /v1/health and /v1/health?minimal=1 scale & concurrency latency check."""

    def test_health_and_minimal_scale_and_concurrency_with_thousands_of_discovered_files(
        self,
    ) -> None:
        num_targets = 10
        seeds_per_target = 400
        expected_total = num_targets * seeds_per_target  # 4,000 real files on disk

        with tempfile.TemporaryDirectory(prefix="worker_health_scale_") as tmp:
            root = Path(tmp).resolve()
            disc_dir = root / "fuzz_discovered"
            crashes_dir = root / "fuzz_crashes"
            for t_idx in range(num_targets):
                t_dir = disc_dir / f"target_{t_idx:02d}"
                t_dir.mkdir(parents=True, exist_ok=True)
                for s_idx in range(seeds_per_target):
                    (t_dir / f"s_{s_idx:04d}").write_bytes(b"x")

            # Seed 2 private crash records to exercise metadata-cached crash summary too.
            sample_art = root / "crash_sample.bin"
            sample_art.write_bytes(b"!")
            for c_idx in range(2):
                _save_private_crash(
                    fuzz_crashes_dir=crashes_dir,
                    target=f"target_{c_idx:02d}",
                    commit_sha="c" * 40,
                    reproduced=True,
                    artifact_path=sample_art,
                    repro_command=f"FUZZ=target_{c_idx:02d} ./fuzz crash",
                    stack_tail="ERROR",
                )

            secret_token = "health-scale-test-token-987654321"
            token_file = root / "credentials.json"
            token_file.write_text(json.dumps({"apiKey": secret_token}), encoding="utf-8")

            cfg = WorkerConfig(
                host="127.0.0.1",
                port=0,
                auth_mode="bearer",
                token_file=token_file,
                clone_dir=root / "clone",
                rag_index_dir=root / "rag_index",
                worktree_dir=root / "wt",
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
                fuzz_corpora_dir=root / "fuzz_corpora",
                tmp_dir=root / "tmp",
                fuzz_discovered_dir=disc_dir,
                fuzz_crashes_dir=crashes_dir,
                dynamic_enabled=True,
                idle_fuzz_enabled=False,
                allow_local_repos=True,
            )
            gm = GitCloneManager(cfg.clone_dir, allow_local_repos=True)
            rag = _ReadyRagEngine(cfg.rag_index_dir)
            server = build_server(
                cfg,
                git_manager=gm,
                static_analyzer=StaticAnalyzer(),
                rag_engine=rag,
                start_rag=False,
                start_dynamic_warmup=False,
            )
            port = server.server_address[1]
            stop = threading.Event()
            srv_thread = threading.Thread(
                target=serve_until_stopped,
                args=(server,),
                kwargs={"stop_event": stop, "install_signals": False},
                daemon=True,
            )
            srv_thread.start()
            auth_hdr = {"Authorization": f"Bearer {secret_token}"}

            def _wait_for_refresh_idle(timeout_s: float = 10.0) -> None:
                idle_ctrl = server.dynamic_manager.idle_fuzzer
                wait_deadline = time.monotonic() + timeout_s
                while time.monotonic() < wait_deadline:
                    with idle_ctrl._lock:
                        if not idle_ctrl._discovered_refresh_in_flight:
                            return
                    time.sleep(0.02)

            try:
                # Phase A: Deterministic non-blocking proof while fuzz_discovered disk walk is held open.
                walk_started = threading.Event()
                release_walk = threading.Event()
                walk_lock = threading.Lock()
                walk_calls = 0

                def _gated_count(path: Path) -> int:
                    nonlocal walk_calls
                    with walk_lock:
                        walk_calls += 1
                    walk_started.set()
                    release_walk.wait(timeout=5.0)
                    return _count_discovered_seeds(path)

                with mock.patch.object(
                    fuzz_deep_runner,
                    "_count_discovered_seeds",
                    side_effect=_gated_count,
                ):
                    try:
                        # Fire 16 concurrent requests (8 full + 8 minimal) BEFORE releasing the disk walk gate.
                        phase_a_paths = [
                            "/v1/health" if idx % 2 == 0 else "/v1/health?minimal=1"
                            for idx in range(16)
                        ]
                        with ThreadPoolExecutor(max_workers=16) as pool:
                            phase_a_results = list(
                                pool.map(
                                    lambda p: _http_get_json(port, p, headers=auth_hdr, timeout_s=5.0),
                                    phase_a_paths,
                                )
                            )
                        self.assertTrue(walk_started.wait(timeout=2.0))
                        # All 16 requests MUST have finished while _gated_count is STILL blocked!
                        self.assertFalse(release_walk.is_set())
                        for path, (code, body, _elapsed) in zip(
                            phase_a_paths, phase_a_results, strict=True
                        ):
                            self.assertEqual(code, 200)
                            self.assertTrue(body["ready"])
                            if "minimal=1" in path:
                                self.assertNotIn("dynamic", body)
                            else:
                                self.assertIn("dynamic", body)
                        with walk_lock:
                            self.assertEqual(
                                walk_calls,
                                1,
                                "Concurrent /v1/health requests must single-flight the async disk walk",
                            )
                    finally:
                        release_walk.set()

                    # Wait for the background walk to publish the exact 4,000 count and clear in-flight.
                    poll_deadline = time.monotonic() + 10.0
                    observed_total = -1
                    while time.monotonic() < poll_deadline:
                        code, body, _ = _http_get_json(port, "/v1/health", headers=auth_hdr)
                        self.assertEqual(code, 200)
                        observed_total = int(body["dynamic"]["idle_fuzzer"]["discovered_seeds_total"])
                        if observed_total == expected_total:
                            break
                        time.sleep(0.05)
                    self.assertEqual(observed_total, expected_total)
                    _wait_for_refresh_idle()

                # Phase B: Real unmocked cold-cache -> warm-cache concurrency burst (64 concurrent HTTP requests).
                server.dynamic_manager.idle_fuzzer.invalidate_discovered_cache()

                def _worker_burst(worker_idx: int) -> list[tuple[str, int, dict[str, Any], float]]:
                    out: list[tuple[str, int, dict[str, Any], float]] = []
                    for step in range(4):
                        path = "/v1/health" if (worker_idx + step) % 2 == 0 else "/v1/health?minimal=1"
                        code, body, elapsed = _http_get_json(port, path, headers=auth_hdr, timeout_s=10.0)
                        out.append((path, code, body, elapsed))
                    return out

                with ThreadPoolExecutor(max_workers=16) as pool:
                    burst_nested = list(pool.map(_worker_burst, range(16)))
                burst_items = [item for sub in burst_nested for item in sub]
                self.assertEqual(len(burst_items), 64)

                full_latencies: list[float] = []
                minimal_latencies: list[float] = []
                for path, code, body, elapsed in burst_items:
                    self.assertEqual(code, 200)
                    self.assertEqual(body["status"], "ok")
                    self.assertTrue(body["ready"])
                    if "minimal=1" in path:
                        minimal_latencies.append(elapsed)
                        self.assertEqual(
                            body,
                            {"status": "ok", "ready": True, "rag": {"state": "ready", "error": ""}},
                        )
                    else:
                        full_latencies.append(elapsed)
                        self.assertIn("dynamic", body)
                        self.assertIn("idle_fuzzer", body["dynamic"])

                self.assertEqual(len(full_latencies), 32)
                self.assertEqual(len(minimal_latencies), 32)
                self.assertLess(
                    max(minimal_latencies),
                    2.0,
                    f"/v1/health?minimal=1 max latency too high: {max(minimal_latencies):.3f}s",
                )
                self.assertLess(
                    max(full_latencies),
                    2.0,
                    f"/v1/health max latency too high: {max(full_latencies):.3f}s",
                )
                self.assertLess(
                    statistics.median(minimal_latencies),
                    0.5,
                    f"/v1/health?minimal=1 median latency too high: {statistics.median(minimal_latencies):.3f}s",
                )
                self.assertLess(
                    statistics.median(full_latencies),
                    0.5,
                    f"/v1/health median latency too high: {statistics.median(full_latencies):.3f}s",
                )

                # Confirm the unmocked async walk converges to 4,000 discovered seeds + 2 crashes.
                poll_deadline = time.monotonic() + 10.0
                final_body: dict[str, Any] = {}
                while time.monotonic() < poll_deadline:
                    code, final_body, _ = _http_get_json(port, "/v1/health", headers=auth_hdr)
                    self.assertEqual(code, 200)
                    if final_body["dynamic"]["idle_fuzzer"]["discovered_seeds_total"] == expected_total:
                        break
                    time.sleep(0.05)
                self.assertEqual(
                    final_body["dynamic"]["idle_fuzzer"]["discovered_seeds_total"],
                    expected_total,
                )
                self.assertEqual(final_body["dynamic"]["idle_fuzzer"]["crashes_found"], 2)
                _wait_for_refresh_idle()
                with server.dynamic_manager.idle_fuzzer._lock:
                    self.assertGreater(
                        server.dynamic_manager.idle_fuzzer._discovered_seeds_cached_at,
                        0.0,
                        "Expected unmocked background disk walk to populate discovered seed cache",
                    )

                # Verify ?minimal=1 strictly bypasses dynamic_manager.status().
                with mock.patch.object(
                    server.dynamic_manager,
                    "status",
                    side_effect=AssertionError("dynamic_manager.status must not be called for ?minimal=1"),
                ):
                    code_min, body_min, _ = _http_get_json(port, "/v1/health?minimal=1", headers=auth_hdr)
                self.assertEqual(code_min, 200)
                self.assertEqual(
                    body_min,
                    {"status": "ok", "ready": True, "rag": {"state": "ready", "error": ""}},
                )
            finally:
                stop.set()
                srv_thread.join(timeout=10.0)
                _wait_for_refresh_idle()


class TestAltMacroProbeToolchainIntegration(_ToolchainTestMixin):
    """Real-toolchain USDT header probe and alternate-macro Clang -fsyntax-only tests."""

    def setUp(self) -> None:
        super().setUp()
        alt_macro_probe.reset_usdt_probe_cache()
        self.addCleanup(alt_macro_probe.reset_usdt_probe_cache)

    def test_real_usdt_header_probe_and_strict_clang_compile(self) -> None:
        _require_native_toolchain(self, tools=("clang++",), clang_runtimes=("usdt",))
        ok, reason = alt_macro_probe.probe_usdt_headers_available("clang++")
        self.assertTrue(ok, f"Expected real <sys/sdt.h> + STAP_PROBEV support: {reason}")

        with tempfile.TemporaryDirectory(prefix="worker_usdt_strict_") as tmp:
            cpp = Path(tmp) / "usdt_strict.cpp"
            cpp.write_text(
                "\n".join(
                    [
                        "#define SDT_USE_VARIADIC 1",
                        "#define _SDT_HAS_SEMAPHORES 1",
                        "#include <sys/sdt.h>",
                        'extern "C" unsigned short ctx_ev0_semaphore;',
                        'extern "C" unsigned short ctx_ev1_semaphore;',
                        "void test_sdt(int a) {",
                        "    STAP_PROBEV(ctx, ev0);",
                        "    STAP_PROBEV(ctx, ev1, a);",
                        "}",
                        "",
                    ]
                ),
                encoding="utf-8",
            )
            proc = subprocess.run(
                [
                    "clang++",
                    "-std=c++20",
                    "-Wall",
                    "-Wextra",
                    "-Wgnu",
                    "-Wextra-semi",
                    "-Wunused-macros",
                    "-Wunreachable-code-aggressive",
                    "-Werror",
                    "-fsyntax-only",
                    str(cpp),
                ],
                capture_output=True,
                text=True,
                timeout=30.0,
                check=False,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"Strict Clang USDT syntax check failed:\n{proc.stdout}\n{proc.stderr}",
            )

    def test_real_alt_macro_probes_afl_diff_and_usdt_config_override(self) -> None:
        _require_native_toolchain(self, tools=("clang++", "git"), clang_runtimes=("usdt",))

        with tempfile.TemporaryDirectory(prefix="worker_alt_macro_") as tmp:
            root = Path(tmp).resolve()
            clone_dir = root / "clone"
            (clone_dir / "src" / "test" / "fuzz").mkdir(parents=True)
            (clone_dir / "src").mkdir(parents=True, exist_ok=True)

            # BASE commit: pre-existing unused static function under __AFL_LOOP, NO extra-semi bug yet
            (clone_dir / "src" / "test" / "fuzz" / "fuzz.cpp").write_text(
                "\n".join(
                    [
                        "#include <cstddef>",
                        "#ifdef __AFL_FUZZ_INIT",
                        "__AFL_FUZZ_INIT()",
                        "#endif",
                        "static void read_stdin() {}",
                        "int main() {",
                        "#ifdef __AFL_LOOP",
                        "    while (__AFL_LOOP(1000)) {",
                        "        (void)__AFL_FUZZ_TESTCASE_BUF;",
                        "        (void)__AFL_FUZZ_TESTCASE_LEN;",
                        "    }",
                        "#else",
                        "    read_stdin();",
                        "#endif",
                        "    return 0;",
                        "}",
                        "",
                    ]
                ),
                encoding="utf-8",
            )
            (clone_dir / "src" / "coins.cpp").write_text(
                "\n".join(
                    [
                        "#include <bitcoin-build-config.h>",
                        "#ifdef ENABLE_TRACING",
                        "#define SDT_USE_VARIADIC 1",
                        "#define _SDT_HAS_SEMAPHORES 1",
                        "#include <sys/sdt.h>",
                        'extern "C" unsigned short utxocache_flush_semaphore;',
                        "void trace_flush(int n) { STAP_PROBEV(utxocache, flush, n); }",
                        "#endif",
                        "int coins_ok() { return 0; }",
                        "",
                    ]
                ),
                encoding="utf-8",
            )
            _run_git_cmd(clone_dir, ["init"])
            _run_git_cmd(clone_dir, ["config", "user.name", "CI"])
            _run_git_cmd(clone_dir, ["config", "user.email", "ci@example.invalid"])
            _run_git_cmd(clone_dir, ["config", "commit.gpgsign", "false"])
            _run_git_cmd(clone_dir, ["add", "."])
            _run_git_cmd(clone_dir, ["commit", "-m", "base"])
            base_sha = _run_git_cmd(clone_dir, ["rev-parse", "HEAD"])

            # HEAD commit: introduces PR #148 trailing ';' on __AFL_FUZZ_INIT(); AND shifts lines
            (clone_dir / "src" / "test" / "fuzz" / "fuzz.cpp").write_text(
                "\n".join(
                    [
                        "// shifted line 1",
                        "#include <cstddef>",
                        "#ifdef __AFL_FUZZ_INIT",
                        "__AFL_FUZZ_INIT();",
                        "#endif",
                        "static void read_stdin() {}",
                        "int main() {",
                        "#ifdef __AFL_LOOP",
                        "    while (__AFL_LOOP(1000)) {",
                        "        (void)__AFL_FUZZ_TESTCASE_BUF;",
                        "        (void)__AFL_FUZZ_TESTCASE_LEN;",
                        "    }",
                        "#else",
                        "    read_stdin();",
                        "#endif",
                        "    return 0;",
                        "}",
                        "",
                    ]
                ),
                encoding="utf-8",
            )
            (clone_dir / "src" / "coins.cpp").write_text(
                "\n".join(
                    [
                        "// touched coins.cpp",
                        "#include <bitcoin-build-config.h>",
                        "#ifdef ENABLE_TRACING",
                        "#define SDT_USE_VARIADIC 1",
                        "#define _SDT_HAS_SEMAPHORES 1",
                        "#include <sys/sdt.h>",
                        'extern "C" unsigned short utxocache_flush_semaphore;',
                        "void trace_flush(int n) { STAP_PROBEV(utxocache, flush, n); }",
                        "#endif",
                        "int coins_ok() { return 1; }",
                        "",
                    ]
                ),
                encoding="utf-8",
            )
            _run_git_cmd(clone_dir, ["add", "."])
            _run_git_cmd(clone_dir, ["commit", "-m", "head"])
            head_sha = _run_git_cmd(clone_dir, ["rev-parse", "HEAD"])

            gm = GitCloneManager(clone_dir)
            cfg = _make_base_dynamic_config(root)
            wt = cfg.worktree_dir
            _run_git_cmd(clone_dir, ["worktree", "add", "--detach", str(wt), head_sha])

            (cfg.build_dir / "src").mkdir(parents=True, exist_ok=True)
            (cfg.build_dir / "src" / "bitcoin-build-config.h").write_text(
                "/* #undef ENABLE_TRACING */\n",
                encoding="utf-8",
            )
            (cfg.build_dir / "compile_commands.json").write_text(
                json.dumps(
                    [
                        {
                            "directory": str(cfg.build_dir),
                            "file": str(wt / "src" / "test" / "fuzz" / "fuzz.cpp"),
                            "arguments": [
                                "clang++",
                                "-std=c++20",
                                "-Wall",
                                "-Wextra",
                                "-Wextra-semi",
                                "-Werror",
                                "-DPROVIDE_FUZZ_MAIN_FUNCTION",
                                "-c",
                                str(wt / "src" / "test" / "fuzz" / "fuzz.cpp"),
                                "-o",
                                str(cfg.build_dir / "fuzz.cpp.o"),
                            ],
                        },
                        {
                            "directory": str(cfg.build_dir),
                            "file": str(wt / "src" / "coins.cpp"),
                            "arguments": [
                                "clang++",
                                "-std=c++20",
                                "-Wall",
                                "-Wextra",
                                "-Wextra-semi",
                                "-Werror",
                                f"-I{cfg.build_dir / 'src'}",
                                "-c",
                                str(wt / "src" / "coins.cpp"),
                                "-o",
                                str(cfg.build_dir / "coins.cpp.o"),
                            ],
                        },
                    ]
                ),
                encoding="utf-8",
            )

            res = alt_macro_probe.run_alt_macro_probes(
                wt,
                ["src/test/fuzz/fuzz.cpp", "src/coins.cpp"],
                base_sha=base_sha,
                head_sha=head_sha,
                config=cfg,
                git_manager=gm,
                job_id="realprobe",
                deadline=time.monotonic() + 120.0,
            )

            self.assertTrue(res["ran"])
            self.assertTrue(res["ok"])
            self.assertTrue(res["base_diff_ran"])
            self.assertIn("afl_persistent", res["profiles_run"])
            self.assertIn("usdt_tracing", res["profiles_run"])
            # Pre-existing read_stdin (-Wunused-function) in BASE is subtracted out;
            # ONLY the new-in-HEAD extra ';' on __AFL_FUZZ_INIT(); remains!
            self.assertEqual(res["preexisting_count"], 1)
            self.assertEqual(len(res["new_diagnostics"]), 1)
            new_d = res["new_diagnostics"][0]
            self.assertEqual(new_d["profile"], "afl_persistent")
            self.assertEqual(new_d["file"], "src/test/fuzz/fuzz.cpp")
            self.assertEqual(new_d["line"], 4)
            self.assertIn("extra-semi", new_d["flag"])
            self.assertFalse(new_d["unattributed"])


if __name__ == "__main__":
    unittest.main()
