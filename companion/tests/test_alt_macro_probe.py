"""Unit tests for bitcoin_audit_worker.alt_macro_probe."""

from __future__ import annotations

import json
import logging
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from bitcoin_audit_worker import alt_macro_probe as amp
from bitcoin_audit_worker.dynamic_runner import DynamicConfig, DynamicRunner
from bitcoin_audit_worker.git_sync import GitCloneManager, run_git
from bitcoin_audit_worker.proc_utils import OOM_GUARD_RETURN_CODE


def _git(repo: Path, *args: str) -> str:
    proc = run_git(list(args), cwd=repo, timeout_s=30.0)
    return proc.stdout.strip()


def _init_git_repo(repo: Path, files: dict[str, str]) -> str:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init")
    _git(repo, "config", "user.name", "Test")
    _git(repo, "config", "user.email", "test@example.invalid")
    _git(repo, "config", "commit.gpgsign", "false")
    for rel, content in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base")
    return _git(repo, "rev-parse", "HEAD")


def _commit_files(repo: Path, files: dict[str, str], msg: str = "head") -> str:
    for rel, content in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", msg)
    return _git(repo, "rev-parse", "HEAD")


class AltMacroProbeUnitTests(unittest.TestCase):
    def setUp(self) -> None:
        super().setUp()
        amp.reset_usdt_probe_cache()
        self.addCleanup(amp.reset_usdt_probe_cache)

    def test_rewrite_compile_command_strips_flags_preserves_sanitizers_and_appends_overrides_last(
        self,
    ) -> None:
        raw_argv = [
            "/usr/bin/ccache",
            "/usr/bin/clang++",
            "-DENABLE_ZMQ=1",
            "-DARENA_DEBUG",
            "-D",
            "DEBUG_LOCKORDER=1",
            "-fsanitize=address,undefined",
            "-Wall",
            "-Wextra-semi",
            "-Werror",
            "-Werror=return-type",
            "-I/data/build/src",
            "-I/data/worktrees/dynamic/src",
            "-MD",
            "-MT",
            "src/init.cpp.o",
            "-MF",
            "src/init.cpp.o.d",
            "-o",
            "src/init.cpp.o",
            "-c",
            "/data/worktrees/dynamic/src/init.cpp",
            "-DDEBUG_LOCKCONTENTION",
        ]
        profile = amp.PROFILES_BY_NAME["debug_macros_off"]
        ov_dir = Path("/tmp/override_dir")
        cmd = amp.rewrite_compile_command(
            raw_argv,
            profile,
            override_include_dir=ov_dir,
            extra_fallback_include_dirs=["/data/build/src/qt/bitcoinqt_autogen/include"],
        )

        # ccache dropped, compiler kept, -I <override_dir> inserted immediately after compiler
        self.assertEqual(cmd[0], "/usr/bin/clang++")
        self.assertEqual(cmd[1:3], ["-I", str(ov_dir)])
        # Build artifacts and -Werror stripped; -fsanitize and -Wextra-semi preserved
        for forbidden in ("-c", "-o", "src/init.cpp.o", "-MD", "-MT", "-MF", "-Werror", "-Werror=return-type"):
            self.assertNotIn(forbidden, cmd)
        self.assertIn("-fsanitize=address,undefined", cmd)
        self.assertIn("-Wextra-semi", cmd)
        self.assertIn("-DENABLE_ZMQ=1", cmd)
        # Debug defines stripped and -U overrides appended AFTER source file & APPEND_CPPFLAGS
        self.assertNotIn("-DARENA_DEBUG", cmd)
        self.assertNotIn("-DDEBUG_LOCKCONTENTION", cmd)
        self.assertNotIn("-DNDEBUG", cmd)
        src_idx = cmd.index("/data/worktrees/dynamic/src/init.cpp")
        syntax_idx = cmd.index("-fsyntax-only")
        undef_idx = cmd.index("-UARENA_DEBUG")
        self.assertLess(src_idx, syntax_idx)
        self.assertLess(syntax_idx, undef_idx)
        self.assertIn("-Wno-error", cmd[syntax_idx:])
        self.assertIn("-ferror-limit=0", cmd[syntax_idx:])
        self.assertIn("/data/build/src/qt/bitcoinqt_autogen/include", cmd)

        # Verify AFL++ profile trailing semicolon inside __AFL_FUZZ_INIT() and non-constant __AFL_LOOP
        afl = amp.PROFILES_BY_NAME["afl_persistent"]
        afl_cmd = amp.rewrite_compile_command(["clang++", "-c", "src/test/fuzz/fuzz.cpp"], afl)
        init_arg = next(a for a in afl_cmd if a.startswith("-D__AFL_FUZZ_INIT()="))
        self.assertTrue(init_arg.endswith(";"))
        self.assertIn("-D__AFL_LOOP(x)=__afl_persistent_loop(x)", afl_cmd)

    def test_patch_build_config_header_and_no_wallet_stub(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            build_dir = root / "build"
            (build_dir / "src").mkdir(parents=True)
            (build_dir / "src" / "bitcoin-build-config.h").write_text(
                "#define ENABLE_WALLET 1\n/* #undef ENABLE_TRACING */\n#define USE_DBUS 1\n",
                encoding="utf-8",
            )

            ov_root = root / "ov"
            nw_dir, nw_err = amp._prepare_profile_override_dir(
                amp.PROFILES_BY_NAME["no_wallet"],
                ov_root,
                primary_build_dir=build_dir,
            )
            self.assertEqual(nw_err, "")
            assert nw_dir is not None
            nw_hdr = (nw_dir / "bitcoin-build-config.h").read_text(encoding="utf-8")
            self.assertIn("/* #undef ENABLE_WALLET */", nw_hdr)
            self.assertNotIn("#define ENABLE_WALLET 1", nw_hdr)
            self.assertTrue((nw_dir / "moc_bitcoingui.cpp").is_file())

            usdt_dir, usdt_err = amp._prepare_profile_override_dir(
                amp.PROFILES_BY_NAME["usdt_tracing"],
                ov_root,
                primary_build_dir=build_dir,
            )
            self.assertEqual(usdt_err, "")
            assert usdt_dir is not None
            usdt_hdr = (usdt_dir / "bitcoin-build-config.h").read_text(encoding="utf-8")
            self.assertIn("#define ENABLE_TRACING 1", usdt_hdr)

    def test_load_compile_commands_dedups_prefers_fuzz_main_and_rejects_generated_or_outside(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            wt = root / "wt"
            bd = root / "build"
            (wt / "src" / "test" / "fuzz").mkdir(parents=True)
            (wt / "src" / "test" / "fuzz" / "fuzz.cpp").write_text("", encoding="utf-8")
            (wt / "src" / "bitcoind.cpp").write_text("", encoding="utf-8")
            bd.mkdir(parents=True)

            entries = [
                {
                    "directory": bd.as_posix(),
                    "file": (wt / "src" / "test" / "fuzz" / "fuzz.cpp").as_posix(),
                    "command": f"clang++ -c {(wt / 'src' / 'test' / 'fuzz' / 'fuzz.cpp').as_posix()}",
                },
                {
                    "directory": bd.as_posix(),
                    "file": (wt / "src" / "test" / "fuzz" / "fuzz.cpp").as_posix(),
                    "command": f"clang++ -DPROVIDE_FUZZ_MAIN_FUNCTION -c {(wt / 'src' / 'test' / 'fuzz' / 'fuzz.cpp').as_posix()}",
                },
                {
                    "directory": bd.as_posix(),
                    "file": (wt / "src" / "bitcoind.cpp").as_posix(),
                    "arguments": ["clang++", "-c", (wt / "src" / "bitcoind.cpp").as_posix()],
                },
                {
                    "directory": bd.as_posix(),
                    "file": (bd / "mocs_compilation.cpp").as_posix(),
                    "command": f"clang++ -c {(bd / 'mocs_compilation.cpp').as_posix()}",
                },
                {
                    "directory": bd.as_posix(),
                    "file": "/usr/include/outside.cpp",
                    "command": "clang++ -c /usr/include/outside.cpp",
                },
                {
                    "directory": bd.as_posix(),
                    "file": "-evil.cpp",
                    "command": "clang++ -c -evil.cpp",
                },
            ]
            db_path = bd / "compile_commands.json"
            db_path.write_text(json.dumps(entries), encoding="utf-8")

            loaded = amp.load_compile_commands(db_path, wt)
            self.assertEqual(set(loaded.keys()), {"src/test/fuzz/fuzz.cpp", "src/bitcoind.cpp"})
            self.assertIn("-DPROVIDE_FUZZ_MAIN_FUNCTION", loaded["src/test/fuzz/fuzz.cpp"].argv)

    def test_select_probes_for_cmake_pr_normal_cpp_header_map_and_skips(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wt = Path(tmp).resolve()
            all_tus = {
                "src/test/fuzz/fuzz.cpp",
                "src/init.cpp",
                "src/sync.cpp",
                "src/test/sync_tests.cpp",
                "src/coins.cpp",
                "src/qt/bitcoingui.cpp",
                "src/qt/notificator.cpp",
                "src/qt/qrimagewidget.cpp",
                "src/zmq/zmqpublishnotifier.cpp",
                "src/wallet/spend.cpp",
                "src/custom_macro_file.cpp",
            }
            for tu in all_tus:
                p = wt / tu
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text("", encoding="utf-8")
            (wt / "src" / "custom_macro_file.cpp").write_text(
                "#ifdef ENABLE_ZMQ\nint z();\n#endif\n",
                encoding="utf-8",
            )
            (wt / "src" / "zmq" / "zmqpublishnotifier.cpp").write_text(
                "#ifdef ENABLE_ZMQ\nint z();\n#endif\n",
                encoding="utf-8",
            )

            compile_db = {
                tu: amp.CompileDbEntry(tu, str(wt), ("clang++", "-c", str(wt / tu)), ())
                for tu in all_tus
            }

            # 1. CMake PR selects canonical profiles, skips no_wallet if nowallet_ran, skips usdt if unavailable
            selected, skipped = amp.select_alt_macro_probes(
                ["CMakeLists.txt"],
                compile_db,
                wt,
                nowallet_ran=True,
                usdt_available=False,
                usdt_skip_reason="no sdt.h",
            )
            profs_selected = {p for p, _t in selected}
            self.assertIn("afl_persistent", profs_selected)
            self.assertIn("debug_macros_off", profs_selected)
            self.assertIn("no_zmq", profs_selected)
            self.assertIn("no_dbus", profs_selected)
            self.assertIn("no_qrcode", profs_selected)
            self.assertNotIn("no_wallet", profs_selected)
            self.assertNotIn("usdt_tracing", profs_selected)
            self.assertEqual(skipped["no_wallet"], "covered by nowallet_compile")
            self.assertEqual(skipped["usdt_tracing"], "no sdt.h")

            # 2. Normal header change maps header -> TUs
            sel_hdr, _ = amp.select_alt_macro_probes(
                ["src/sync.h", "src/qt/notificator.h"],
                compile_db,
                wt,
                nowallet_ran=False,
                usdt_available=True,
            )
            self.assertIn(("debug_macros_off", "src/sync.cpp"), sel_hdr)
            self.assertIn(("debug_macros_off", "src/test/sync_tests.cpp"), sel_hdr)
            self.assertIn(("no_dbus", "src/qt/notificator.cpp"), sel_hdr)

            # 3. Normal C++ PR matches macro triggers while honoring exclude_prefixes (src/zmq/ excluded from no_zmq)
            sel_cpp, _ = amp.select_alt_macro_probes(
                ["src/custom_macro_file.cpp", "src/zmq/zmqpublishnotifier.cpp"],
                compile_db,
                wt,
            )
            self.assertIn(("no_zmq", "src/custom_macro_file.cpp"), sel_cpp)
            self.assertNotIn(("no_zmq", "src/zmq/zmqpublishnotifier.cpp"), sel_cpp)

    def test_probe_usdt_headers_available_caches_and_handles_missing_compiler(self) -> None:
        with mock.patch("subprocess.run", side_effect=FileNotFoundError("no clang++")) as m_run:
            ok1, reason1 = amp.probe_usdt_headers_available("nonexistent-clang++")
            ok2, reason2 = amp.probe_usdt_headers_available("nonexistent-clang++")
        self.assertFalse(ok1)
        self.assertFalse(ok2)
        self.assertEqual(reason1, reason2)
        self.assertEqual(m_run.call_count, 1)

        amp.reset_usdt_probe_cache()
        fake_ok = subprocess.CompletedProcess(["clang++"], 0, "", "")
        with mock.patch("subprocess.run", return_value=fake_ok) as m_run2:
            ok3, reason3 = amp.probe_usdt_headers_available("clang++")
        self.assertTrue(ok3)
        self.assertEqual(reason3, "")
        self.assertEqual(m_run2.call_count, 1)

    def test_parse_probe_diagnostics_rejects_system_and_outside_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wt = Path(tmp).resolve() / "wt"
            (wt / "src" / "test" / "fuzz").mkdir(parents=True)
            out = "\n".join(
                [
                    "/usr/include/sys/sdt.h:12:5: warning: system header warn [-Wgnu]",
                    "/data/build/src/bitcoin-build-config.h:3:1: warning: build dir warn [-Wunused-macros]",
                    f"{wt}/../escape.cpp:1:1: warning: traversal [-Wunused]",
                    f"{wt}/src/test/fuzz/fuzz.cpp:44:18: warning: extra ';' [-Wc++98-compat-extra-semi]",
                    f"{wt}/src/test/fuzz/fuzz.cpp:44:18: note: expanded from macro",
                    f"{wt}/src/test/fuzz/fuzz.cpp:205:13: warning: unused function 'read_stdin' [-Wunused-function]",
                ]
            )
            diags = amp.parse_probe_diagnostics(out, wt)
            self.assertEqual(len(diags), 2)
            self.assertEqual(diags[0].file, "src/test/fuzz/fuzz.cpp")
            self.assertEqual(diags[0].line, 44)
            self.assertEqual(diags[0].flag, "-Wc++98-compat-extra-semi")
            self.assertEqual(diags[1].line, 205)
            self.assertEqual(diags[1].flag, "-Wunused-function")

    def test_lazy_base_diff_skips_base_on_clean_head_and_diffs_noisy_head_ignoring_line_shifts(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            clone_dir = root / "clone"
            base_sha = _init_git_repo(
                clone_dir,
                {
                    "src/test/fuzz/fuzz.cpp": "static void read_stdin() {}\nint main() { return 0; }\n",
                    "CMakeLists.txt": "cmake_minimum_required(VERSION 3.22)\n",
                },
            )
            head_sha = _commit_files(
                clone_dir,
                {
                    "src/test/fuzz/fuzz.cpp": "\n\n// shifted lines\nstatic void read_stdin() {}\n__AFL_FUZZ_INIT();\n",
                },
            )
            gm = GitCloneManager(clone_dir)
            wt = root / "wt"
            _git(clone_dir, "worktree", "add", "--detach", str(wt), head_sha)
            build_dir = root / "build"
            build_dir.mkdir(parents=True)
            (build_dir / "compile_commands.json").write_text(
                json.dumps(
                    [
                        {
                            "directory": build_dir.as_posix(),
                            "file": (wt / "src" / "test" / "fuzz" / "fuzz.cpp").as_posix(),
                            "command": f"clang++ -DPROVIDE_FUZZ_MAIN_FUNCTION -c {(wt / 'src' / 'test' / 'fuzz' / 'fuzz.cpp').as_posix()}",
                        }
                    ]
                ),
                encoding="utf-8",
            )
            cfg = DynamicConfig(
                worktree_dir=wt,
                build_dir=build_dir,
                tmp_dir=root / "tmp",
                build_jobs=2,
            )

            # Case 1: Clean HEAD -> zero Base worktree creation!
            with (
                mock.patch.object(amp, "_exec_subproc", return_value=(0, "", False, 0.1)) as m_exec,
                mock.patch.object(amp, "_run_lazy_base_diff") as m_base,
            ):
                clean_res = amp.run_alt_macro_probes(
                    wt,
                    ["src/test/fuzz/fuzz.cpp"],
                    base_sha=base_sha,
                    head_sha=head_sha,
                    config=cfg,
                    git_manager=gm,
                    job_id="clean1",
                    deadline=time.monotonic() + 60.0,
                )
            self.assertTrue(clean_res["ran"])
            self.assertTrue(clean_res["ok"])
            self.assertFalse(clean_res["base_diff_ran"])
            self.assertEqual(clean_res["new_diagnostics"], [])
            self.assertEqual(clean_res["preexisting_count"], 0)
            m_base.assert_not_called()
            self.assertGreaterEqual(m_exec.call_count, 1)

            # Case 2: Noisy HEAD -> lazy Base diff subtracts pre-existing read_stdin (at shifted line 1 vs 4)
            # and keeps ONLY the new PR #148 extra-semi diagnostic!
            def fake_subproc(cmd, *, cwd, env=None, timeout_s=120.0, low_priority=True):
                cmd_str = " ".join(cmd)
                if "noisy1_bp" in cmd_str:
                    # Base worktree path
                    wt_arg = next(a for a in cmd if a.replace("\\", "/").endswith("src/test/fuzz/fuzz.cpp"))
                    return (
                        0,
                        f"{wt_arg}:1:13: warning: unused function 'read_stdin' [-Wunused-function]\n",
                        False,
                        0.1,
                    )
                if "-D__AFL_FUZZ_INIT()" in cmd_str:
                    return (
                        0,
                        f"{wt.as_posix()}/src/test/fuzz/fuzz.cpp:4:13: warning: unused function 'read_stdin' [-Wunused-function]\n"
                        f"{wt.as_posix()}/src/test/fuzz/fuzz.cpp:5:18: warning: extra ';' [-Wc++98-compat-extra-semi]\n",
                        False,
                        0.1,
                    )
                return 0, "", False, 0.1

            with mock.patch.object(amp, "_exec_subproc", side_effect=fake_subproc):
                noisy_res = amp.run_alt_macro_probes(
                    wt,
                    ["src/test/fuzz/fuzz.cpp"],
                    base_sha=base_sha,
                    head_sha=head_sha,
                    config=cfg,
                    git_manager=gm,
                    job_id="noisy1",
                    deadline=time.monotonic() + 60.0,
                )

            self.assertTrue(noisy_res["ran"])
            self.assertTrue(noisy_res["ok"])
            self.assertTrue(noisy_res["base_diff_ran"])
            self.assertEqual(noisy_res["preexisting_count"], 1)
            self.assertEqual(len(noisy_res["new_diagnostics"]), 1)
            self.assertEqual(noisy_res["new_diagnostics"][0]["flag"], "-Wc++98-compat-extra-semi")
            self.assertFalse(noisy_res["new_diagnostics"][0]["unattributed"])
            # Base worktree temp directory was cleaned up in finally
            self.assertFalse((root / "tmp" / "noisy1_bp").exists())

    def test_cmake_pr_base_configure_fallback_and_fallback_include_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            clone_dir = root / "clone"
            base_sha = _init_git_repo(
                clone_dir,
                {
                    "CMakeLists.txt": "project(test)\n",
                    "src/test/fuzz/fuzz.cpp": "int main() { return 0; }\n",
                },
            )
            head_sha = _commit_files(
                clone_dir,
                {"CMakeLists.txt": "project(test)\nadd_compile_options(-Wextra-semi)\n"},
            )
            gm = GitCloneManager(clone_dir)
            wt = root / "wt"
            _git(clone_dir, "worktree", "add", "--detach", str(wt), head_sha)
            build_dir = root / "build"
            build_dir.mkdir(parents=True)
            gen_inc = build_dir / "src" / "qt" / "bitcoinqt_autogen" / "include"
            gen_inc.mkdir(parents=True)
            (build_dir / "compile_commands.json").write_text(
                json.dumps(
                    [
                        {
                            "directory": build_dir.as_posix(),
                            "file": (wt / "src" / "test" / "fuzz" / "fuzz.cpp").as_posix(),
                            "arguments": [
                                "clang++",
                                f"-I{(build_dir / 'src').as_posix()}",
                                f"-I{gen_inc.as_posix()}",
                                "-DPROVIDE_FUZZ_MAIN_FUNCTION",
                                "-c",
                                (wt / "src" / "test" / "fuzz" / "fuzz.cpp").as_posix(),
                            ],
                        }
                    ]
                ),
                encoding="utf-8",
            )
            cfg = DynamicConfig(worktree_dir=wt, build_dir=build_dir, tmp_dir=root / "tmp", build_jobs=2)

            # 1. Base configure fails -> graceful un-diffed fallback preserving Head diagnostics
            def fake_fail_base_cfg(cmd, *, cwd, env=None, timeout_s=120.0, low_priority=True):
                if cmd[0] == "cmake":
                    return 1, "CMake Error: base configure broken\n", False, 0.1
                if "-D__AFL_FUZZ_INIT()" in " ".join(cmd):
                    return 0, f"{wt}/src/test/fuzz/fuzz.cpp:1:5: warning: extra ';' [-Wextra-semi]\n", False, 0.1
                return 0, "", False, 0.1

            with (
                mock.patch.object(amp, "probe_usdt_headers_available", return_value=(False, "no sdt")),
                mock.patch.object(amp, "_exec_subproc", side_effect=fake_fail_base_cfg),
            ):
                res_fb = amp.run_alt_macro_probes(
                    wt,
                    ["CMakeLists.txt"],
                    base_sha=base_sha,
                    head_sha=head_sha,
                    config=cfg,
                    git_manager=gm,
                    job_id="cmfail",
                    deadline=time.monotonic() + 60.0,
                )
            self.assertFalse(res_fb["base_diff_ran"])
            self.assertIn("base CMake configure failed", res_fb["base_diff_skipped_reason"])
            self.assertEqual(len(res_fb["new_diagnostics"]), 1)
            self.assertTrue(res_fb["new_diagnostics"][0]["unattributed"])

            # 2. Base configure succeeds -> Base probe receives /data/build fallback -I dirs after base build dir
            seen_base_probe_cmds: list[list[str]] = []

            def fake_ok_base_cfg(cmd, *, cwd, env=None, timeout_s=120.0, low_priority=True):
                if cmd[0] == "cmake":
                    b_idx = cmd.index("-B") + 1
                    s_idx = cmd.index("-S") + 1
                    b_dir = Path(cmd[b_idx])
                    s_dir = Path(cmd[s_idx])
                    (b_dir / "src").mkdir(parents=True, exist_ok=True)
                    (b_dir / "compile_commands.json").write_text(
                        json.dumps(
                            [
                                {
                                    "directory": b_dir.as_posix(),
                                    "file": (s_dir / "src" / "test" / "fuzz" / "fuzz.cpp").as_posix(),
                                    "arguments": [
                                        "clang++",
                                        f"-I{(b_dir / 'src').as_posix()}",
                                        "-DPROVIDE_FUZZ_MAIN_FUNCTION",
                                        "-c",
                                        (s_dir / "src" / "test" / "fuzz" / "fuzz.cpp").as_posix(),
                                    ],
                                }
                            ]
                        ),
                        encoding="utf-8",
                    )
                    return 0, "", False, 0.1
                if "cmok_bp" in " ".join(cmd):
                    seen_base_probe_cmds.append(list(cmd))
                    return 0, "", False, 0.1
                if "-D__AFL_FUZZ_INIT()" in " ".join(cmd):
                    return 0, f"{wt}/src/test/fuzz/fuzz.cpp:1:5: warning: extra ';' [-Wextra-semi]\n", False, 0.1
                return 0, "", False, 0.1

            with (
                mock.patch.object(amp, "probe_usdt_headers_available", return_value=(False, "no sdt")),
                mock.patch.object(amp, "_exec_subproc", side_effect=fake_ok_base_cfg),
            ):
                res_ok = amp.run_alt_macro_probes(
                    wt,
                    ["CMakeLists.txt"],
                    base_sha=base_sha,
                    head_sha=head_sha,
                    config=cfg,
                    git_manager=gm,
                    job_id="cmok",
                    deadline=time.monotonic() + 60.0,
                )
            self.assertTrue(res_ok["base_diff_ran"])
            self.assertEqual(len(res_ok["new_diagnostics"]), 1)
            self.assertFalse(res_ok["new_diagnostics"][0]["unattributed"])
            self.assertEqual(len(seen_base_probe_cmds), 1)
            self.assertIn(gen_inc.as_posix(), seen_base_probe_cmds[0])

    def test_oom_guard_parallel_and_host_memory_retry_at_workers_1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            wt = root / "wt"
            bd = root / "build"
            (wt / "src").mkdir(parents=True)
            (wt / "src" / "sync.cpp").write_text("#ifdef DEBUG_LOCKORDER\n#endif\n", encoding="utf-8")
            (wt / "src" / "init.cpp").write_text("#ifdef ENABLE_ZMQ\n#endif\n", encoding="utf-8")
            bd.mkdir(parents=True)
            (bd / "compile_commands.json").write_text(
                json.dumps(
                    [
                        {
                            "directory": bd.as_posix(),
                            "file": (wt / "src" / "sync.cpp").as_posix(),
                            "arguments": ["clang++", "-c", (wt / "src" / "sync.cpp").as_posix()],
                        },
                        {
                            "directory": bd.as_posix(),
                            "file": (wt / "src" / "init.cpp").as_posix(),
                            "arguments": ["clang++", "-DENABLE_ZMQ=1", "-c", (wt / "src" / "init.cpp").as_posix()],
                        },
                    ]
                ),
                encoding="utf-8",
            )
            cfg = DynamicConfig(
                worktree_dir=wt,
                build_dir=bd,
                tmp_dir=root / "tmp",
                build_jobs=4,
                max_worker_ram_gb=16,
                min_host_free_ram_gb=4,
            )

            attempts: dict[str, int] = {}

            def fake_oom_then_ok(cmd, *, cwd, env=None, timeout_s=120.0, low_priority=True):
                key = next(a for a in cmd if a.endswith(".cpp"))
                attempts[key] = attempts.get(key, 0) + 1
                if key.endswith("sync.cpp") and attempts[key] == 1:
                    return (
                        OOM_GUARD_RETURN_CODE,
                        "[OOM-GUARD] Terminated subprocess group: host_avail=2048MB dropped below reserve=4096MB\n",
                        False,
                        0.2,
                    )
                return 0, "", False, 0.1

            with (
                mock.patch.object(amp, "read_host_memory_mb", return_value=(32768.0, 24000.0)),
                mock.patch.object(amp, "_exec_subproc", side_effect=fake_oom_then_ok),
                mock.patch.object(amp, "wait_for_host_memory", return_value=(True, "")) as m_wait,
            ):
                res = amp.run_alt_macro_probes(
                    wt,
                    ["src/sync.cpp", "src/init.cpp"],
                    base_sha="a" * 40,
                    head_sha="a" * 40,
                    config=cfg,
                    job_id="oom1",
                    deadline=time.monotonic() + 60.0,
                )
            self.assertTrue(res["ran"])
            self.assertTrue(res["ok"])
            self.assertFalse(res["oom_guarded"])
            self.assertEqual(m_wait.call_count, 1)
            self.assertEqual(attempts[(wt / "src" / "sync.cpp").as_posix()], 2)
            self.assertEqual(attempts[(wt / "src" / "init.cpp").as_posix()], 1)

    def test_advisory_non_gating_fast_paths_and_info_logging_in_dynamic_runner(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            upstream = root / "upstream"
            base_sha = _init_git_repo(
                upstream,
                {
                    "src/init.cpp": "#include <vector>\n#ifdef ENABLE_ZMQ\nint f() { return 0; }\n#endif\n",
                },
            )
            comment_head = _commit_files(
                upstream,
                {
                    "src/init.cpp": "// comment only\n#include <vector>\n#ifdef ENABLE_ZMQ\nint f() { return 0; }\n#endif\n",
                },
                msg="comment only",
            )
            iwyu_head = _commit_files(
                upstream,
                {
                    "src/init.cpp": "// comment only\n#ifdef ENABLE_ZMQ\nint f() { return 0; }\n#endif\n",
                },
                msg="iwyu include removal",
            )

            cfg = DynamicConfig(
                worktree_dir=root / "wt",
                build_dir=root / "build",
                fuzz_build_dir=root / "build-fuzz",
                ccache_dir=root / "ccache",
                tmp_dir=root / "tmp",
                clang_tidy_enabled=False,
                alt_macro_probes_enabled=True,
                compile_matrix_enabled=False,
                fuzz_enabled=False,
                mutation_enabled=False,
                valgrind_fuzz_enabled=False,
                fuzz_coverage_enabled=False,
            )
            gm = GitCloneManager(root / "clone", allow_local_repos=True)
            runner = DynamicRunner(cfg, gm)

            fake_build_ok = (
                {
                    "ran": True,
                    "ok": True,
                    "oom_guarded": False,
                    "skipped_no_cpp_changes": False,
                    "sanitizers": cfg.sanitizers,
                    "targets": ["all"],
                    "elapsed_s": 0.2,
                    "ccache_hit_rate": "90.0%",
                    "diff_warnings": [],
                    "error_tail": "",
                },
                False,
            )
            fake_amp_hit = {
                **amp.default_alt_macro_probes_result(),
                "ran": True,
                "ok": True,
                "elapsed_s": 0.5,
                "probed_count": 1,
                "profiles_run": ["no_zmq"],
                "new_diagnostics": [
                    {
                        "profile": "no_zmq",
                        "tu": "src/init.cpp",
                        "file": "src/init.cpp",
                        "line": 3,
                        "severity": "error",
                        "flag": "",
                        "text": "src/init.cpp:3: error: missing include",
                        "unattributed": False,
                    }
                ],
            }

            # 1. Comment-only fast path must SKIP alt_macro_probes
            wt_comment = root / "wt_comment"
            _git(upstream, "worktree", "add", "--detach", str(wt_comment), comment_head)
            with (
                mock.patch.object(gm, "prepare_worktree", return_value=wt_comment),
                mock.patch.object(runner, "_run_primary_build", return_value=fake_build_ok),
                mock.patch.object(amp, "run_alt_macro_probes", return_value=fake_amp_hit) as m_amp,
            ):
                res_comment = runner.run_job(
                    job_id="c1",
                    repo_url=upstream.as_uri(),
                    base_sha=base_sha,
                    head_sha=comment_head,
                    suites=["ctest_all"],
                    changed_files=["src/init.cpp"],
                    has_prod_cpp_changes=True,
                )
            self.assertTrue(res_comment["comment_only_fast_path"])
            m_amp.assert_not_called()

            # 2. IWYU fast path MUST run alt_macro_probes, never flip build["ok"]/all_passed, and log at INFO (never WARNING)
            wt_iwyu = root / "wt_iwyu"
            _git(upstream, "worktree", "add", "--detach", str(wt_iwyu), iwyu_head)
            with (
                mock.patch.object(gm, "prepare_worktree", return_value=wt_iwyu),
                mock.patch.object(runner, "_run_primary_build", return_value=fake_build_ok),
                mock.patch.object(amp, "run_alt_macro_probes", return_value=fake_amp_hit) as m_amp2,
                self.assertLogs("bitcoin_audit_worker.dynamic", level=logging.INFO) as log_cm,
            ):
                res_iwyu = runner.run_job(
                    job_id="i1",
                    repo_url=upstream.as_uri(),
                    base_sha=comment_head,
                    head_sha=iwyu_head,
                    suites=[],
                    changed_files=["src/init.cpp"],
                    has_prod_cpp_changes=True,
                )
            self.assertTrue(res_iwyu["iwyu_fast_path"])
            m_amp2.assert_called_once()
            self.assertTrue(res_iwyu["build"]["ok"])
            self.assertTrue(res_iwyu["all_passed"])
            self.assertEqual(len(res_iwyu["build"]["alt_macro_probes"]["new_diagnostics"]), 1)
            amp_log_records = [r for r in log_cm.records if "alt_macro_probes" in r.getMessage()]
            self.assertTrue(amp_log_records)
            self.assertTrue(all(r.levelno == logging.INFO for r in amp_log_records))

    def test_edge_cases_qt_wallet_only_skip_multiline_trigger_brackets_and_base_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            wt = root / "wt"
            bd = root / "build"
            (wt / "src" / "qt").mkdir(parents=True)
            (bd / "src").mkdir(parents=True)
            # Non-canonical Qt wallet-only file mentioning ENABLE_WALLET must NOT be probed under no_wallet
            (wt / "src" / "qt" / "walletview.cpp").write_text(
                "#ifdef ENABLE_WALLET\nint w();\n#endif\n",
                encoding="utf-8",
            )
            # Non-Qt file with backslash-continued #if trigger SHOULD match no_zmq
            (wt / "src" / "multiline.cpp").write_text(
                "#if defined(FOO) && \\\n    defined(ENABLE_ZMQ)\nint z();\n#endif\n",
                encoding="utf-8",
            )
            (bd / "src" / "bitcoin-build-config.h").write_text("#define X 1\n", encoding="utf-8")

            db = {
                "src/qt/walletview.cpp": amp.CompileDbEntry(
                    "src/qt/walletview.cpp", str(bd), ("clang++", "-c", str(wt / "src/qt/walletview.cpp")), ()
                ),
                "src/multiline.cpp": amp.CompileDbEntry(
                    "src/multiline.cpp", str(bd), ("clang++", "-c", str(wt / "src/multiline.cpp")), ()
                ),
            }
            sel, _ = amp.select_alt_macro_probes(
                ["src/qt/walletview.cpp", "src/multiline.cpp"],
                db,
                wt,
            )
            self.assertNotIn(("no_wallet", "src/qt/walletview.cpp"), sel)
            self.assertIn(("no_zmq", "src/multiline.cpp"), sel)

            # Bracketed expression buf[0] must not be misparsed as compiler flag '0',
            # and relative generated header existing only in build_dir must be rejected.
            out = (
                f"{wt}/src/multiline.cpp:10:5: error: invalid operands to buf[0]\n"
                "src/bitcoin-build-config.h:1:1: warning: generated header [-Wunused-macros]\n"
            )
            diags = amp.parse_probe_diagnostics(out, wt, base_dir=str(bd))
            self.assertEqual(len(diags), 1)
            self.assertEqual(diags[0].flag, "")
            self.assertEqual(diags[0].message, "invalid operands to buf[0]")

            # Base probe timeout must report base_diff_ran=False and non-empty base_diff_skipped_reason
            clone = root / "clone"
            base_sha = _init_git_repo(
                clone,
                {"src/test/fuzz/fuzz.cpp": "int main() { return 0; }\n"},
            )
            head_sha = _commit_files(
                clone,
                {"src/test/fuzz/fuzz.cpp": "__AFL_FUZZ_INIT();\nint main() { return 0; }\n"},
            )
            gm = GitCloneManager(clone)
            wt_fuzz = root / "wt_fuzz"
            _git(clone, "worktree", "add", "--detach", str(wt_fuzz), head_sha)
            (bd / "compile_commands.json").write_text(
                json.dumps(
                    [
                        {
                            "directory": bd.as_posix(),
                            "file": (wt_fuzz / "src/test/fuzz/fuzz.cpp").as_posix(),
                            "arguments": ["clang++", "-c", (wt_fuzz / "src/test/fuzz/fuzz.cpp").as_posix()],
                        }
                    ]
                ),
                encoding="utf-8",
            )
            cfg = DynamicConfig(worktree_dir=wt_fuzz, build_dir=bd, tmp_dir=root / "tmp", build_jobs=1)

            def fake_base_timeout(cmd, *, cwd, env=None, timeout_s=120.0, low_priority=True):
                if "bto1_bp" in " ".join(cmd):
                    return 0, "", True, 0.1
                if "-D__AFL_FUZZ_INIT()" in " ".join(cmd):
                    return 0, f"{wt_fuzz}/src/test/fuzz/fuzz.cpp:1:1: warning: extra ';' [-Wextra-semi]\n", False, 0.1
                return 0, "", False, 0.1

            with mock.patch.object(amp, "_exec_subproc", side_effect=fake_base_timeout):
                res_to = amp.run_alt_macro_probes(
                    wt_fuzz,
                    ["src/test/fuzz/fuzz.cpp"],
                    base_sha=base_sha,
                    head_sha=head_sha,
                    config=cfg,
                    git_manager=gm,
                    job_id="bto1",
                    deadline=time.monotonic() + 60.0,
                )
            self.assertFalse(res_to["base_diff_ran"])
            self.assertIn("base probe timed out", res_to["base_diff_skipped_reason"])
            self.assertTrue(res_to["timed_out"])
            self.assertEqual(len(res_to["new_diagnostics"]), 1)
            self.assertTrue(res_to["new_diagnostics"][0]["unattributed"])


if __name__ == "__main__":
    unittest.main()
