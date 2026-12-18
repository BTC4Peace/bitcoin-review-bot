"""Tests for FuzzLabScheduler, FuzzLabHTTPServer, dashboard_html, and CLI."""

from __future__ import annotations

import contextlib
import http.client
import io
import json
import os
import tempfile
import threading
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest import mock

from bitcoin_fuzz_lab.cli import main as cli_main
from bitcoin_fuzz_lab.config import FuzzerConfig
from bitcoin_fuzz_lab.crash_vault import CrashVault
from bitcoin_fuzz_lab.engines.base import EngineSlotResult
from bitcoin_fuzz_lab.git_builder import BuildResult
from bitcoin_fuzz_lab.llm_author.providers import BaseAuthorBackend, CreditCheckResult
from bitcoin_fuzz_lab.scheduler import FuzzLabScheduler, OverrideRequest
from bitcoin_fuzz_lab.server import FuzzLabHTTPServer, FuzzLabRequestHandler, build_server
from bitcoin_fuzz_lab.target_planner import TargetDescriptor


class _FakeTargetPlanner:
    def __init__(self) -> None:
        self._ephyra = [TargetDescriptor(name="txgraph_model", kind="ephyra", tier="A")]
        self._libfuzzer = [TargetDescriptor(name="script", kind="libfuzzer", tier="A")]

    def all_targets(self, *, kind: str | None = None):
        if kind == "ephyra":
            return list(self._ephyra)
        if kind == "libfuzzer":
            return list(self._libfuzzer)
        return [*self._ephyra, *self._libfuzzer]

    def refresh(self, *args, **kwargs):
        del args, kwargs
        return self.all_targets()

    def select_next(self, *, kind: str | None = None, override_targets=None):
        pool = self.all_targets(kind=kind)
        if override_targets is not None:
            pool = [d for d in pool if d.name in override_targets]
        return pool[0] if pool else None

    def stats(self):
        return {
            "total_targets": 2,
            "tier_a_targets": 2,
            "tier_b_targets": 0,
            "divergent_files_count": 1,
            "fork_tier_a_weight": 0.60,
            "credit": 0.0,
            "tier_a_picks": 1,
            "tier_b_picks": 0,
            "tier_a_share": 1.0,
        }


class _StubCreditBackend(BaseAuthorBackend):
    def __init__(self, *, ok: bool = True) -> None:
        super().__init__("deepseek_api")
        self._ok = ok

    def check_credits(self, *, force: bool = False) -> CreditCheckResult:
        del force
        return CreditCheckResult(
            backend=self.name,
            ok=self._ok,
            summary="5.00 USD" if self._ok else "0.00 USD",
            reason="" if self._ok else "insufficient balance",
            balance_usd=5.0 if self._ok else 0.0,
        )

    def generate_round(self, **kwargs):
        raise NotImplementedError


class SchedulerTests(unittest.TestCase):
    def test_round_robin_cycling_honggfuzz_seccomp_skip_override_and_clear_cache(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = FuzzerConfig(
                data_dir=root / "data",
                qa_assets_url="",
                replay_interval_slots=4,
            )
            executed: list[str] = []

            def _mk_runner(name: str):
                def _run(*args, **kwargs):
                    executed.append(name)
                    return EngineSlotResult(engine=name, target=kwargs.get("target", "t"), ok=True, execs=10)
                return _run

            # 1. All 4 engines ready + periodic replay after 4 slots
            sched = FuzzLabScheduler(
                cfg,
                target_planner=_FakeTargetPlanner(),  # type: ignore[arg-type]
                ephyra_runner=_mk_runner("ephyra"),
                afl_runner=_mk_runner("afl"),
                honggfuzz_runner=_mk_runner("honggfuzz"),
                libfuzzer_runner=_mk_runner("libfuzzer"),
                replay_runner=_mk_runner("replay"),
                hfuzz_probe_fn=lambda: (True, "ok"),
            )
            sched.run_startup_probes()
            sched._current_worktree = root / "wt"
            sched._target_sha = "a" * 40

            for _ in range(5):
                sched.run_next_slot()
            self.assertEqual(executed, ["ephyra", "afl", "honggfuzz", "libfuzzer", "replay"])

            # 2. Honggfuzz seccomp unavailable -> skips honggfuzz cleanly
            executed.clear()
            sched2 = FuzzLabScheduler(
                cfg,
                target_planner=_FakeTargetPlanner(),  # type: ignore[arg-type]
                ephyra_runner=_mk_runner("ephyra"),
                afl_runner=_mk_runner("afl"),
                honggfuzz_runner=_mk_runner("honggfuzz"),
                libfuzzer_runner=_mk_runner("libfuzzer"),
                replay_runner=_mk_runner("replay"),
                hfuzz_probe_fn=lambda: (False, "unavailable_seccomp"),
            )
            sched2.run_startup_probes()
            sched2._current_worktree = root / "wt"
            sched2._target_sha = "a" * 40
            self.assertEqual(sched2.status()["engines"]["honggfuzz"]["status"], "unavailable_seccomp")

            for _ in range(4):
                sched2.run_next_slot()
            self.assertEqual(executed, ["ephyra", "afl", "libfuzzer", "ephyra"])

            # 3. Override start, expiry auto-revert, and cancel
            ov = sched2.start_override(ref_type="pr", ref="42", duration_s=120)
            self.assertTrue(ov["active"])
            self.assertEqual(ov["ref_label"], "pr-42")
            self.assertEqual(sched2.status()["ref_label"], "pr-42")

            # Force expiry in the past
            past = (datetime.now(UTC) - timedelta(seconds=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
            assert sched2._override is not None
            sched2._override = OverrideRequest(
                ref_type=sched2._override.ref_type,
                ref=sched2._override.ref,
                duration_s=sched2._override.duration_s,
                requested_at=sched2._override.requested_at,
                expires_at=past,
                commit_sha=sched2._override.commit_sha,
                ref_label=sched2._override.ref_label,
                targets=sched2._override.targets,
            )
            self.assertTrue(sched2.check_override_expiry())
            self.assertFalse(sched2.current_override_dict()["active"])
            self.assertEqual(sched2.status()["ref_label"], cfg.target_branch)

            sched2.start_override(ref_type="sha", ref="b" * 40, duration_s=600)
            cancelled = sched2.cancel_override()
            self.assertFalse(cancelled["active"])

            # 4. clear_cache preserves crashes & custom harnesses by default
            (cfg.data_dir / "build_afl").mkdir(parents=True)
            (cfg.data_dir / "build_afl" / "marker").write_text("x", encoding="utf-8")
            (cfg.crashes_dir / "crash_1").mkdir(parents=True)
            (cfg.crashes_dir / "crash_1" / "trace.txt").write_text("keep", encoding="utf-8")
            (cfg.harnesses_dir / "custom" / "my_h").mkdir(parents=True)
            (cfg.harnesses_dir / "custom" / "my_h" / "Cargo.toml").write_text("keep", encoding="utf-8")

            clear_res = sched2.clear_cache(clear_afl_build=True)
            self.assertIn("clear_afl_build", clear_res["cleared"])
            self.assertIn("clear_crashes", clear_res["preserved"])
            self.assertIn("clear_custom_harnesses", clear_res["preserved"])
            self.assertFalse((cfg.data_dir / "build_afl").exists())
            self.assertTrue((cfg.crashes_dir / "crash_1" / "trace.txt").is_file())
            self.assertTrue((cfg.harnesses_dir / "custom" / "my_h" / "Cargo.toml").is_file())

    def test_sync_and_build_does_not_cache_tree_hash_on_failure_preempt_or_empty(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wt = root / "wt"
            wt.mkdir()
            cfg = FuzzerConfig(
                data_dir=root / "data",
                target_repo_url="https://github.com/example-org/fork.git",
                qa_assets_url="",
            )
            fake_git = mock.MagicMock()
            fake_git.sync_repos.return_value = "a" * 40
            fake_git.prepare_worktree.return_value = wt
            fake_git.compute_cpp_tree_hash.return_value = "treehash_v1"

            fake_planner = mock.MagicMock()
            fake_planner.all_targets.return_value = []
            fake_planner.stats.return_value = {}

            fake_builder = mock.MagicMock()
            build_dir = cfg.data_dir / "build_fuzz_nosan"

            # 1. Preempted build must NOT cache _tree_hash
            fake_builder.build_all.return_value = {
                "build_fuzz_nosan": BuildResult(preset="build_fuzz_nosan", build_dir=build_dir, ok=False, preempted=True)
            }
            sched = FuzzLabScheduler(
                cfg,
                git_manager=fake_git,
                build_manager=fake_builder,
                target_planner=fake_planner,
            )
            self.assertFalse(sched.sync_and_build())
            self.assertEqual(sched.status()["tree_hash"], "")

            # 2. Failed build must NOT cache _tree_hash
            fake_builder.build_all.return_value = {
                "build_fuzz_nosan": BuildResult(preset="build_fuzz_nosan", build_dir=build_dir, ok=False, error="ninja err")
            }
            self.assertFalse(sched.sync_and_build())
            self.assertEqual(sched.status()["tree_hash"], "")

            # 3. Empty build_all result (paused before first build) must NOT cache _tree_hash
            fake_builder.build_all.return_value = {}
            self.assertFalse(sched.sync_and_build())
            self.assertEqual(sched.status()["tree_hash"], "")
            self.assertEqual(fake_builder.build_all.call_count, 3)

            # 4. Clean build succeeds, caches _tree_hash, and skips rebuild on next sync
            fake_builder.build_all.return_value = {
                "build_fuzz_nosan": BuildResult(preset="build_fuzz_nosan", build_dir=build_dir, ok=True)
            }
            self.assertTrue(sched.sync_and_build())
            self.assertEqual(sched.status()["tree_hash"], "treehash_v1")
            self.assertTrue(sched.sync_and_build())
            self.assertTrue(sched.status()["build_skipped_unchanged"])
            self.assertEqual(fake_builder.build_all.call_count, 4)

    def test_override_transitions_trigger_immediate_sync_despite_long_poll_interval(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = FuzzerConfig(
                data_dir=root / "data",
                target_repo_url="https://github.com/example-org/fork.git",
                qa_assets_url="",
                poll_interval_s=3600,
            )
            sched = FuzzLabScheduler(
                cfg,
                target_planner=_FakeTargetPlanner(),  # type: ignore[arg-type]
                ephyra_runner=lambda *a, **kw: EngineSlotResult(engine="ephyra", target="txgraph_model", ok=True),
                afl_runner=lambda *a, **kw: EngineSlotResult(engine="afl", target="script", ok=True),
                honggfuzz_runner=lambda *a, **kw: EngineSlotResult(engine="honggfuzz", target="script", ok=True),
                libfuzzer_runner=lambda *a, **kw: EngineSlotResult(engine="libfuzzer", target="script", ok=True),
                replay_runner=lambda *a, **kw: EngineSlotResult(engine="replay", target="script", ok=True),
                hfuzz_probe_fn=lambda: (True, "ok"),
            )
            sched._probes_done = True
            sched._current_worktree = root / "wt"

            with mock.patch.object(sched, "sync_and_build", return_value=True) as m_sync:
                # 1. start_override sets _sync_needed=True -> run_once calls sync_and_build even if poll_interval_s=3600
                sched._last_sync_monotonic = 10**12
                sched.start_override(ref_type="pr", ref="55", duration_s=600)
                self.assertTrue(sched._sync_needed)
                sched.run_once()
                self.assertEqual(m_sync.call_count, 1)

                # Clear _sync_needed as a completed sync_and_build would
                sched._sync_needed = False
                sched._last_sync_monotonic = 10**12

                # 2. cancel_override sets _sync_needed=True -> run_once calls sync_and_build immediately
                sched.cancel_override()
                self.assertTrue(sched._sync_needed)
                sched.run_once()
                self.assertEqual(m_sync.call_count, 2)

                # 3. check_override_expiry sets _sync_needed=True -> run_once calls sync_and_build immediately
                sched._sync_needed = False
                sched._last_sync_monotonic = 10**12
                sched.start_override(ref_type="sha", ref="c" * 40, duration_s=600)
                sched._sync_needed = False
                sched._last_sync_monotonic = 10**12
                past = (datetime.now(UTC) - timedelta(seconds=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
                assert sched._override is not None
                sched._override = OverrideRequest(
                    ref_type=sched._override.ref_type,
                    ref=sched._override.ref,
                    duration_s=sched._override.duration_s,
                    requested_at=sched._override.requested_at,
                    expires_at=past,
                    commit_sha=sched._override.commit_sha,
                    ref_label=sched._override.ref_label,
                    targets=sched._override.targets,
                )
                sched.run_once()
                self.assertEqual(m_sync.call_count, 3)

    def test_build_failure_backoff_error_surfacing_and_skipped_slot_sleep(self) -> None:
        from bitcoin_fuzz_lab.dashboard_html import render_dashboard

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wt = root / "wt"
            wt.mkdir()
            cfg = FuzzerConfig(
                data_dir=root / "data",
                target_repo_url="https://github.com/example-org/fork.git",
                qa_assets_url="",
                poll_interval_s=3600,
            )
            fake_git = mock.MagicMock()
            fake_git.sync_repos.return_value = "a" * 40
            fake_git.prepare_worktree.return_value = wt
            fake_git.compute_cpp_tree_hash.return_value = "treehash_fail"

            fake_builder = mock.MagicMock()
            fake_builder.build_all.return_value = {
                "build_fuzz_nosan": BuildResult(
                    preset="build_fuzz_nosan",
                    build_dir=cfg.data_dir / "build_fuzz_nosan",
                    ok=False,
                    error="CMake Error: Could NOT find CapnProto (missing: CAPNP_EXECUTABLE)",
                )
            }

            skip_runner = lambda *a, **kw: EngineSlotResult(
                engine=kw.get("engine", "afl"),
                target=kw.get("target", "script"),
                ok=True,
                skipped_reason="missing_fuzz_bin",
            )
            ok_runner = lambda *a, **kw: EngineSlotResult(
                engine="ephyra",
                target=kw.get("target", "txgraph_model"),
                ok=True,
                execs=25,
                duration_s=5.0,
            )

            sched = FuzzLabScheduler(
                cfg,
                git_manager=fake_git,
                build_manager=fake_builder,
                target_planner=_FakeTargetPlanner(),  # type: ignore[arg-type]
                ephyra_runner=skip_runner,
                afl_runner=skip_runner,
                honggfuzz_runner=skip_runner,
                libfuzzer_runner=skip_runner,
                replay_runner=skip_runner,
                hfuzz_probe_fn=lambda: (False, "unavailable_seccomp"),
            )

            # First tick triggers sync_and_build -> fails, enters degraded backoff, surfaces error
            sched.run_once()
            self.assertEqual(fake_builder.build_all.call_count, 1)
            st = sched.status()
            self.assertEqual(st["status"], "degraded")
            self.assertIn("CapnProto", st["last_error"])
            self.assertIn("build_fuzz_nosan", st["build_errors"])
            self.assertIn("CapnProto", st["build_errors"]["build_fuzz_nosan"])

            html_out = render_dashboard(st, authorized=True)
            self.assertIn("Build error details", html_out)
            self.assertIn("CapnProto", html_out)

            # Immediate second tick MUST NOT spin-retry build_all while inside backoff
            sched.run_once()
            self.assertEqual(fake_builder.build_all.call_count, 1)
            self.assertGreaterEqual(sched._loop_sleep_seconds(), 10.0)

            # Once backoff expires, next run_once retries build_all; succeeding clears errors & resets sleep
            sched._next_retry_monotonic = 0.001
            fake_builder.build_all.return_value = {
                "build_fuzz_nosan": BuildResult(
                    preset="build_fuzz_nosan",
                    build_dir=cfg.data_dir / "build_fuzz_nosan",
                    ok=True,
                )
            }
            sched._ephyra_runner = ok_runner
            sched._afl_runner = ok_runner
            sched._libfuzzer_runner = ok_runner
            sched.run_once()
            self.assertEqual(fake_builder.build_all.call_count, 2)
            st2 = sched.status()
            self.assertEqual(st2["build_errors"], {})
            self.assertEqual(st2["last_error"], "")
            self.assertEqual(sched._loop_sleep_seconds(), 0.5)


class HTTPServerAndCLITests(unittest.TestCase):
    def _request(
        self,
        port: int,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            hdrs = dict(headers or {})
            if body is not None and "Content-Length" not in hdrs:
                hdrs["Content-Length"] = str(len(body))
            conn.request(method, path, body=body, headers=hdrs)
            resp = conn.getresponse()
            data = resp.read()
            resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, resp_hdrs, data
        finally:
            conn.close()

    def test_bearer_mode_endpoints_crash_privacy_and_coverage_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            token = "test-bearer-token-abc123"
            cov_dir = root / "data" / "coverage"
            (cov_dir / "ephyra" / "txgraph_model" / "html").mkdir(parents=True)
            (cov_dir / "ephyra" / "txgraph_model" / "html" / "index.html").write_text(
                "<html><body>cov</body></html>", encoding="utf-8"
            )

            cfg = FuzzerConfig(
                data_dir=root / "data",
                http_host="127.0.0.1",
                http_port=0,
                auth_mode="bearer",
                api_token_env="FUZZ_LAB_API_KEY",
                llm_enabled=False,
            )
            with mock.patch.dict(os.environ, {"FUZZ_LAB_API_KEY": token}, clear=False):
                vault = CrashVault(cfg.crashes_dir)
                rec, _ = vault.record_crash(
                    engine="libfuzzer",
                    target="script",
                    target_sha="c" * 40,
                    ref_label="master",
                    trace_text="PRIVATE_TRACE_SECRET\n#0 0x100 in Eval src/script/interpreter.cpp:10\n",
                    repro_bytes=b"\xde\xad\xbe\xef",
                    repro_cmd="FUZZ=script ./fuzz reproducer.bin",
                )
                sched = FuzzLabScheduler(cfg, crash_vault=vault)
                sched._engines["honggfuzz"]["status"] = "unavailable_seccomp"
                srv = build_server(cfg, scheduler=sched, start_scheduler=False)
                port = srv.server_address[1]
                srv_thread = threading.Thread(target=srv.serve_forever, daemon=True)
                srv_thread.start()

                try:
                    # 1. /v1/health and /v1/status
                    st_h, _, body_h = self._request(port, "GET", "/v1/health")
                    self.assertEqual(st_h, 200)
                    health = json.loads(body_h.decode("utf-8"))
                    self.assertEqual(health["crashes_count"], 1)
                    self.assertEqual(health["engines"]["honggfuzz"]["status"], "unavailable_seccomp")

                    st_s, _, body_s = self._request(port, "GET", "/v1/status")
                    self.assertEqual(st_s, 200)
                    self.assertIn("tier_stats", json.loads(body_s.decode("utf-8")))

                    # 2. Unauthorized GET / hides private crash rows/links; authorized shows them
                    st_dash_anon, _, body_dash_anon = self._request(port, "GET", "/")
                    self.assertEqual(st_dash_anon, 200)
                    html_anon = body_dash_anon.decode("utf-8")
                    self.assertIn("unavailable_seccomp", html_anon)
                    self.assertIn("Aggregate crashes recorded: <strong>1</strong>", html_anon)
                    self.assertNotIn(rec.crash_id, html_anon)
                    self.assertNotIn("reproducer.bin", html_anon)
                    self.assertNotIn(rec.signature, html_anon)

                    auth_hdr = {"Authorization": f"Bearer {token}"}
                    st_dash_auth, _, body_dash_auth = self._request(port, "GET", "/", headers=auth_hdr)
                    self.assertEqual(st_dash_auth, 200)
                    html_auth = body_dash_auth.decode("utf-8")
                    self.assertIn(rec.crash_id, html_auth)
                    self.assertIn("reproducer.bin", html_auth)
                    self.assertIn("trace.txt", html_auth)

                    # 3. Protected endpoints reject unauthenticated / bad bearer with 401
                    for method, ep in (
                        ("GET", "/v1/crashes"),
                        ("GET", f"/v1/crashes/{rec.crash_id}"),
                        ("GET", f"/v1/crashes/{rec.crash_id}/artifact/trace.txt"),
                        ("POST", "/v1/override"),
                        ("POST", "/v1/campaign/run"),
                        ("POST", "/v1/cache/clear"),
                    ):
                        code_401, _, _ = self._request(port, method, ep)
                        self.assertEqual(code_401, 401, f"Expected 401 for {method} {ep}")

                    # 4. Authorized /v1/crashes*
                    c_list_code, _, c_list_body = self._request(port, "GET", "/v1/crashes", headers=auth_hdr)
                    self.assertEqual(c_list_code, 200)
                    self.assertEqual(json.loads(c_list_body.decode("utf-8"))["count"], 1)

                    c_det_code, _, c_det_body = self._request(
                        port, "GET", f"/v1/crashes/{rec.crash_id}", headers=auth_hdr
                    )
                    self.assertEqual(c_det_code, 200)
                    self.assertIn("PRIVATE_TRACE_SECRET", json.loads(c_det_body.decode("utf-8"))["trace_tail"])

                    art_code, _, art_body = self._request(
                        port,
                        "GET",
                        f"/v1/crashes/{rec.crash_id}/artifact/reproducer.bin",
                        headers=auth_hdr,
                    )
                    self.assertEqual(art_code, 200)
                    self.assertEqual(art_body, b"\xde\xad\xbe\xef")

                    # 5. Coverage serving and traversal block
                    cov_ok, _, cov_body = self._request(port, "GET", "/coverage/ephyra/txgraph_model/html/")
                    self.assertEqual(cov_ok, 200)
                    self.assertIn(b"cov", cov_body)

                    for bad_cov in ("/coverage/../crashes", "/coverage/%2e%2e/crashes", "/coverage/..\\crashes"):
                        cov_bad, _, _ = self._request(port, "GET", bad_cov)
                        self.assertIn(cov_bad, (400, 403), bad_cov)

                    # 6. POST /v1/override
                    ov_code, _, ov_body = self._request(
                        port,
                        "POST",
                        "/v1/override",
                        headers={**auth_hdr, "Content-Type": "application/json"},
                        body=json.dumps(
                            {"action": "start", "ref_type": "pr", "ref": "77", "duration_s": 1200}
                        ).encode("utf-8"),
                    )
                    self.assertEqual(ov_code, 202)
                    self.assertTrue(json.loads(ov_body.decode("utf-8"))["override"]["active"])

                    ov_cancel, _, ov_cancel_body = self._request(
                        port,
                        "POST",
                        "/v1/override",
                        headers={**auth_hdr, "Content-Type": "application/json"},
                        body=json.dumps({"action": "cancel"}).encode("utf-8"),
                    )
                    self.assertEqual(ov_cancel, 200)
                    self.assertFalse(json.loads(ov_cancel_body.decode("utf-8"))["override"]["active"])

                    # 7. POST /v1/campaign/run returns 403 when llm_enabled=False
                    camp_403, _, _ = self._request(
                        port,
                        "POST",
                        "/v1/campaign/run",
                        headers={**auth_hdr, "Content-Type": "application/json"},
                        body=json.dumps({"subsystem": "txgraph"}).encode("utf-8"),
                    )
                    self.assertEqual(camp_403, 403)

                    # 8. POST /v1/cache/clear validation + execution
                    cc_bad, _, _ = self._request(
                        port,
                        "POST",
                        "/v1/cache/clear",
                        headers={**auth_hdr, "Content-Type": "application/json"},
                        body=json.dumps({"unknown_flag": True}).encode("utf-8"),
                    )
                    self.assertEqual(cc_bad, 400)

                    cc_bad_type, _, _ = self._request(
                        port,
                        "POST",
                        "/v1/cache/clear",
                        headers={**auth_hdr, "Content-Type": "application/json"},
                        body=json.dumps({"clear_work": "yes"}).encode("utf-8"),
                    )
                    self.assertEqual(cc_bad_type, 400)

                    cc_ok, _, cc_body = self._request(
                        port,
                        "POST",
                        "/v1/cache/clear",
                        headers={**auth_hdr, "Content-Type": "application/json"},
                        body=json.dumps({"clear_afl_build": True}).encode("utf-8"),
                    )
                    self.assertEqual(cc_ok, 200)
                    cc_json = json.loads(cc_body.decode("utf-8"))
                    self.assertIn("clear_afl_build", cc_json["cleared"])
                    self.assertIn("clear_crashes", cc_json["preserved"])
                finally:
                    srv.shutdown()
                    srv.server_close()
                    srv_thread.join(timeout=2.0)

    def test_proxy_mode_unknown_auth_mode_and_campaign_run_202(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Proxy mode trusts ONLY the configured non-loopback gateway_ip for read-only GETs
            # (never 127.0.0.1 / ::1, so untrusted fuzz targets cannot download crashes over
            # loopback without a Bearer token), while mutating POST endpoints always require Bearer.
            cfg_proxy = FuzzerConfig(
                data_dir=root / "d1",
                http_host="127.0.0.1",
                http_port=0,
                auth_mode="proxy",
                gateway_ip="10.0.0.1",
                api_token_env="FUZZ_LAB_PROXY_TEST_KEY",
                llm_enabled=True,
            )
            sched = FuzzLabScheduler(cfg_proxy)
            sched.campaign_manager._explicit_backend = _StubCreditBackend(ok=True)
            vault = sched.crash_vault
            rec, _ = vault.record_crash(
                engine="ephyra",
                target="txgraph_model",
                target_sha="f" * 40,
                ref_label="master",
                trace_text="panicked at src/lib.rs:1: fail\nEPHYRA_REPLAY=1:1\n",
                ephyra_replay_text="EPHYRA_REPLAY=1:1",
            )
            srv = build_server(cfg_proxy, scheduler=sched, start_scheduler=False)
            self.assertEqual(srv.trusted_proxy_ips, frozenset({"10.0.0.1"}))
            self.assertEqual(FuzzLabHTTPServer._build_trusted_ips("127.0.0.1"), frozenset())
            self.assertEqual(FuzzLabHTTPServer._build_trusted_ips("::1"), frozenset())
            self.assertEqual(FuzzLabHTTPServer._build_trusted_ips("::ffff:127.0.0.1"), frozenset())
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                # Loopback /v1/health stays accessible for local healthchecks without Bearer
                st_health, _, _ = self._request(port, "GET", "/v1/health")
                self.assertEqual(st_health, 200)

                # Unauthenticated loopback GET / hides private crash rows and /v1/crashes* returns 401
                st, _, body = self._request(port, "GET", "/")
                self.assertEqual(st, 200)
                self.assertNotIn(rec.crash_id, body.decode("utf-8"))

                st_cr_anon, _, _ = self._request(port, "GET", "/v1/crashes")
                self.assertEqual(st_cr_anon, 401)
                st_art_anon, _, _ = self._request(
                    port, "GET", f"/v1/crashes/{rec.crash_id}/artifact/trace.txt"
                )
                self.assertEqual(st_art_anon, 401)

                with mock.patch.dict(os.environ, {"FUZZ_LAB_PROXY_TEST_KEY": "proxy-write-secret-999"}):
                    auth_hdr = {"Authorization": "Bearer proxy-write-secret-999"}
                    # Loopback with valid Bearer token is authorized for both dashboard & /v1/crashes
                    st_auth, _, body_auth = self._request(port, "GET", "/", headers=auth_hdr)
                    self.assertEqual(st_auth, 200)
                    self.assertIn(rec.crash_id, body_auth.decode("utf-8"))

                    st_cr_auth, _, _ = self._request(port, "GET", "/v1/crashes", headers=auth_hdr)
                    self.assertEqual(st_cr_auth, 200)

                    # Unauthenticated POST is rejected even in proxy mode (dashboard is strictly read-only)
                    st_denied, _, _ = self._request(
                        port,
                        "POST",
                        "/v1/campaign/run",
                        headers={"Content-Type": "application/json"},
                        body=json.dumps({"subsystem": "txgraph_model"}).encode("utf-8"),
                    )
                    self.assertEqual(st_denied, 401)

                    with mock.patch.object(sched.campaign_manager, "run_campaign") as m_run:
                        st_camp, _, camp_body = self._request(
                            port,
                            "POST",
                            "/v1/campaign/run",
                            headers={
                                "Content-Type": "application/json",
                                **auth_hdr,
                            },
                            body=json.dumps({"subsystem": "txgraph_model"}).encode("utf-8"),
                        )
                        self.assertEqual(st_camp, 202)
                        camp_json = json.loads(camp_body.decode("utf-8"))
                        self.assertEqual(camp_json["status"], "started")
                        self.assertEqual(camp_json["subsystem"], "txgraph_model")
                        with srv._campaign_threads_lock:
                            threads = list(srv._campaign_threads)
                        for th in threads:
                            th.join(timeout=2.0)
                        self.assertEqual(m_run.call_count, 1)

                # Unknown auth_mode fails closed (401)
                object.__setattr__(cfg_proxy, "auth_mode", "invalid_mode")
                st_unk, _, _ = self._request(port, "GET", "/v1/crashes")
                self.assertEqual(st_unk, 401)
            finally:
                srv.shutdown()
                srv.server_close()
                t.join(timeout=2.0)

    def test_cli_help_and_status(self) -> None:
        buf_help = io.StringIO()
        with self.assertRaises(SystemExit) as ctx_help, contextlib.redirect_stdout(buf_help):
            cli_main(["--help"])
        self.assertEqual(ctx_help.exception.code, 0)
        self.assertIn("bitcoin-fuzz-lab", buf_help.getvalue())

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            vault = CrashVault(data_dir / "crashes")
            vault.record_crash(
                engine="libfuzzer",
                target="script",
                target_sha="a" * 40,
                ref_label="custom-cli-branch",
                trace_text="#0 0x100 in Eval src/script/interpreter.cpp:10\n",
                repro_bytes=b"\x01\x02",
            )
            cfg_file = root / "cfg.toml"
            cfg_file.write_text(
                f'[target]\ntarget_repo_url = "https://github.com/example-org/fork.git"\n'
                f'target_branch = "custom-cli-branch"\n'
                f'[paths]\ndata_dir = "{data_dir.as_posix()}"\n',
                encoding="utf-8",
            )

            # Flags BEFORE subcommand
            buf_before = io.StringIO()
            with contextlib.redirect_stdout(buf_before):
                rc_before = cli_main(["--config", str(cfg_file), "--allow-local-repos", "status"])
            self.assertEqual(rc_before, 0)
            parsed_before = json.loads(buf_before.getvalue())
            self.assertEqual(parsed_before["target_branch"], "custom-cli-branch")
            self.assertEqual(parsed_before["crashes_count"], 1)

            # Flags AFTER subcommand must also preserve cfg_file & --allow-local-repos
            buf_after = io.StringIO()
            with contextlib.redirect_stdout(buf_after):
                rc_after = cli_main(["status", "--config", str(cfg_file), "--allow-local-repos"])
            self.assertEqual(rc_after, 0)
            parsed_after = json.loads(buf_after.getvalue())
            self.assertEqual(parsed_after["target_branch"], "custom-cli-branch")
            self.assertEqual(parsed_after["crashes_count"], 1)


if __name__ == "__main__":
    unittest.main()
