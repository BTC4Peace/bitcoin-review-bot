"""Unit tests for bitcoin_review_bot.stats."""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from bitcoin_review_bot.stats import compute_review_stats, format_stats_report


def _write_json(path: Path, payload: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


class StatsTests(unittest.TestCase):
    def test_validation_empty_and_missing_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work_dir = Path(td) / "work"
            with self.assertRaises(ValueError):
                compute_review_stats(work_dir, days=-1)
            with self.assertRaises(ValueError):
                compute_review_stats(work_dir, days=True)  # type: ignore[arg-type]

            empty = compute_review_stats(work_dir, days=14)
            self.assertEqual(empty["reports_count"], 0)
            self.assertEqual(empty["structured_reports_count"], 0)
            self.assertEqual(empty["legacy_reports_count"], 0)
            rendered = format_stats_report(empty)
            self.assertIn("No post-review reports found", rendered)

    def test_mixed_structured_and_legacy_reports_window_and_corrupt_skip(self) -> None:
        now_utc = datetime(2026, 12, 19, 12, 0, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as td:
            work_dir = Path(td) / "work"
            pr_dir = work_dir / "post_reviews"
            pr_dir.mkdir(parents=True, exist_ok=True)

            # 1. Structured report within window (2 days old)
            _write_json(
                pr_dir / "20261217T120000Z_pr101_aaaaaaaa.json",
                {
                    "created_at_utc": (now_utc - timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "pr_number": 101,
                    "verdict": "good",
                    "elapsed_s": 2.0,
                    "usage": {"prompt": 400, "cache_hit": 100, "completion": 50, "total": 450},
                    "hygiene_findings": [],
                    "metadata": {
                        "run_metrics": {
                            "triage": "routine",
                            "help_wanted": False,
                            "degraded": False,
                            "pipeline_elapsed_s": 60.0,
                            "total_tokens": 5000,
                            "total_prompt": 4000,
                            "total_cache_hit": 2000,
                            "total_completion": 800,
                            "total_reasoning": 200,
                            "total_rounds": 10,
                            "stages": {
                                "audit_a": {
                                    "model": "deepseek-reasoner",
                                    "ok": True,
                                    "rounds": 4,
                                    "elapsed_s": 20.0,
                                    "prompt": 2000,
                                    "cache_hit": 1000,
                                    "completion": 400,
                                    "reasoning": 100,
                                    "total": 2500,
                                },
                                "judge": {
                                    "model": "gemini-neon",
                                    "ok": True,
                                    "rounds": 2,
                                    "elapsed_s": 10.0,
                                    "prompt": 2000,
                                    "cache_hit": 1000,
                                    "completion": 400,
                                    "reasoning": 100,
                                    "total": 2500,
                                },
                            },
                            "dynamic": {
                                "ran": True,
                                "all_passed": True,
                                "timed_out": False,
                                "elapsed_s": 30.0,
                                "survivors_count": 1,
                                "uncovered_lines_count": 2,
                                "ccache_hit_pct": 90.0,
                                "min_mem_avail_mb": 4096.0,
                                "max_load_1m": 3.5,
                                "samples_above_85c": 1,
                                "diff_warnings_count": 1,
                                "mutation_killed_unit": 3,
                                "mutation_killed_func": 1,
                                "mutation_survived": 1,
                                "fuzz_cov_pct": 80.0,
                            },
                            "repro": {
                                "ran": True,
                                "total": 2,
                                "verified_count": 1,
                                "disproved_count": 1,
                                "pre_existing_count": 0,
                                "inconclusive_count": 0,
                                "security_hold": False,
                                "total_worker_elapsed_s": 8.0,
                                "outcomes": {
                                    "REPRODUCED_REGRESSION": 1,
                                    "NOT_REPRODUCED": 1,
                                },
                            },
                        }
                    },
                },
            )

            # 2. Legacy report without run_metrics AND missing created_at_utc (falls back to mtime)
            legacy_path = pr_dir / "20261218T120000Z_pr102_bbbbbbbb.json"
            _write_json(
                legacy_path,
                {
                    "pr_number": 102,
                    "verdict": "attention",
                    "elapsed_s": 10.0,
                    "rounds_used": 3,
                    "usage": {"prompt": 800, "cache_hit": 200, "completion": 100, "reasoning": 0, "total": 900},
                    "hygiene_findings": ["Surviving mutant"],
                    "posted_review": "> **Risk:** Medium\n\nTriage: help-wanted\n",
                },
            )
            legacy_mtime = (now_utc - timedelta(days=1)).timestamp()
            os.utime(legacy_path, (legacy_mtime, legacy_mtime))

            # 3. Old structured report outside 14-day window (30 days old)
            _write_json(
                pr_dir / "20261119T120000Z_pr99_cccccccc.json",
                {
                    "created_at_utc": (now_utc - timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "pr_number": 99,
                    "verdict": "flaw",
                    "hygiene_findings": ["Leaked path"],
                    "metadata": {
                        "run_metrics": {
                            "triage": "help-wanted",
                            "degraded": True,
                            "pipeline_elapsed_s": 120.0,
                            "total_tokens": 1000,
                            "total_prompt": 1000,
                            "total_cache_hit": 0,
                            "total_completion": 0,
                            "total_reasoning": 0,
                            "total_rounds": 4,
                            "stages": {},
                            "dynamic": {"ran": False},
                            "repro": {"ran": False},
                        }
                    },
                },
            )

            # 4. Corrupt JSON and non-dict JSON -> skipped safely
            (pr_dir / "broken.json").write_text("{not valid json", encoding="utf-8")
            _write_json(pr_dir / "list_root.json", [1, 2, 3])

            with (
                mock.patch.object(subprocess, "run", side_effect=AssertionError("no subprocess allowed")),
                mock.patch.object(urllib.request, "urlopen", side_effect=AssertionError("no network allowed")),
            ):
                stats_14 = compute_review_stats(work_dir, days=14, now_utc=now_utc)
                stats_all = compute_review_stats(work_dir, days=0, now_utc=now_utc)

            self.assertEqual(stats_14["reports_count"], 2)
            self.assertEqual(stats_14["structured_reports_count"], 1)
            self.assertEqual(stats_14["legacy_reports_count"], 1)
            self.assertEqual(stats_14["skipped_corrupt_count"], 2)
            self.assertEqual(stats_14["unique_prs_count"], 2)
            self.assertEqual(stats_14["verdicts"], {"good": 1, "attention": 1, "flaw": 0})
            self.assertEqual(stats_14["triage"], {"routine": 1, "help-wanted": 1, "unknown": 0})
            self.assertEqual(stats_14["hygiene_flagged_reports"], 1)
            self.assertEqual(stats_14["total_hygiene_findings"], 1)
            self.assertEqual(stats_14["tokens"]["total"], 5900)
            self.assertEqual(stats_14["tokens"]["prompt"], 4800)
            self.assertEqual(stats_14["tokens"]["cache_hit"], 2200)
            self.assertEqual(stats_14["latency_s"]["p50"], 35.0)
            self.assertEqual(stats_14["dynamic"]["ran_count"], 1)
            self.assertEqual(stats_14["dynamic"]["mutation_kill_rate_pct"], 80.0)
            self.assertEqual(stats_14["dynamic"]["avg_fuzz_cov_pct"], 80.0)
            self.assertEqual(stats_14["repro"]["verified_count"], 1)
            self.assertEqual(stats_14["repro"]["disproved_count"], 1)
            self.assertIn("audit_a", stats_14["stages"])

            # days=0 includes the 30-day-old report too
            self.assertEqual(stats_all["reports_count"], 3)
            self.assertEqual(stats_all["structured_reports_count"], 2)
            self.assertEqual(stats_all["legacy_reports_count"], 1)
            self.assertEqual(stats_all["degraded_count"], 1)
            self.assertEqual(stats_all["verdicts"]["flaw"], 1)

            rendered = format_stats_report(stats_14)
            self.assertIn("Bitcoin Review Bot Stats (last 14 day(s))", rendered)
            self.assertIn("Reports: 2 total (structured=1, legacy=1, corrupt_skipped=2)", rendered)
            self.assertIn("audit_a", rendered)
            self.assertIn("Mutation: runs=1 | kill_rate=80.0%", rendered)
            self.assertIn("Repro Verification:", rendered)

    def test_stage_ordering_and_alignment_for_multipass_stages(self) -> None:
        now_utc = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as td:
            work_dir = Path(td) / "work"
            pr_dir = work_dir / "post_reviews"
            pr_dir.mkdir(parents=True, exist_ok=True)
            stage_stub = {
                "model": "gemini-4-neon-xhigh",
                "ok": True,
                "rounds": 2,
                "elapsed_s": 10.0,
                "prompt": 1000,
                "cache_hit": 500,
                "completion": 100,
                "reasoning": 50,
                "total": 1150,
            }
            _write_json(
                pr_dir / "20261222T110000Z_pr301_dddddddd.json",
                {
                    "created_at_utc": (now_utc - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "pr_number": 301,
                    "verdict": "good",
                    "hygiene_findings": [],
                    "metadata": {
                        "run_metrics": {
                            "triage": "routine",
                            "degraded": False,
                            "pipeline_elapsed_s": 70.0,
                            "total_tokens": 8050,
                            "total_prompt": 7000,
                            "total_cache_hit": 3500,
                            "total_completion": 700,
                            "total_reasoning": 350,
                            "total_rounds": 14,
                            "stages": {
                                "challenge_reconcile": dict(stage_stub),
                                "repro_reconcile": dict(stage_stub),
                                "active_breaker": dict(stage_stub),
                                "repro_writer": dict(stage_stub),
                                "challenger": dict(stage_stub),
                                "judge": dict(stage_stub),
                                "test_auditor": dict(stage_stub),
                                "checklist_auditor": dict(stage_stub),
                                "audit_b": dict(stage_stub),
                                "audit_a": dict(stage_stub),
                            },
                            "dynamic": {"ran": False},
                            "repro": {
                                "ran": False,
                                "breaker_ran": True,
                                "breaker_probes_planned": 2,
                                "breaker_probes_executed": 2,
                                "breaker_hits_count": 1,
                                "breaker_seeds_harvested": 1,
                            },
                        }
                    },
                },
            )
            stats = compute_review_stats(work_dir, days=14, now_utc=now_utc)
            expected_order = [
                "audit_a",
                "audit_b",
                "checklist_auditor",
                "test_auditor",
                "judge",
                "challenger",
                "challenge_reconcile",
                "repro_writer",
                "active_breaker",
                "repro_reconcile",
            ]
            self.assertEqual(list(stats["stages"].keys()), expected_order)
            self.assertEqual(stats["repro"]["breaker_ran_count"], 1)
            self.assertEqual(stats["repro"]["breaker_probes_planned"], 2)
            self.assertEqual(stats["repro"]["breaker_hits_count"], 1)
            self.assertEqual(stats["repro"]["breaker_seeds_harvested"], 1)
            rendered = format_stats_report(stats)
            positions = [rendered.index(name) for name in expected_order]
            self.assertEqual(positions, sorted(positions))
            self.assertIn("Active Breaker: runs=1 | planned=2 | executed=2 | hits=1 | seeds_harvested=1", rendered)


if __name__ == "__main__":
    unittest.main()
