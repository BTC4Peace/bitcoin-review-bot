"""Shared data models for bitcoin-review-bot."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal


@dataclass
class TokenUsage:
    """Normalized token and call-count usage across stages and providers."""

    prompt: int = 0
    cache_hit: int = 0
    completion: int = 0
    reasoning: int = 0
    total: int = 0
    api_calls: int = 0
    tool_calls: int = 0

    def add(self, other: TokenUsage) -> None:
        self.prompt += other.prompt
        self.cache_hit += other.cache_hit
        self.completion += other.completion
        self.reasoning += other.reasoning
        self.total += other.total
        self.api_calls += other.api_calls
        self.tool_calls += other.tool_calls


@dataclass(frozen=True, slots=True)
class DiffPayload:
    """Isolated diff context and metadata extracted for a merge commit."""

    base_sha: str
    merge_sha: str
    title: str
    body: str
    diff_stat: str
    diff: str
    diff_mode: str
    changed_files: tuple[str, ...] = ()
    truncated: bool = False
    original_diff_bytes: int = 0
    pr_body: str = ""
    static_analysis: str = ""
    historical_bugs: str = ""
    ci_status: str = ""
    conflict_resolution: str = ""
    overlapping_open_prs: str = ""
    dynamic_verification: str = ""
    mutation_testing: str = ""
    fuzz_coverage: str = ""

    @property
    def touches_src(self) -> bool:
        return any(path.startswith("src/") for path in self.changed_files)

    @property
    def touches_tests(self) -> bool:
        return any(
            path.startswith("test/")
            or "/test/" in path
            or path.endswith(("_test.cpp", "_tests.cpp", "_tests.py"))
            for path in self.changed_files
        )


@dataclass(frozen=True, slots=True)
class WorkerAnalysisResult:
    """Outcome of querying the companion audit worker /v1/analyze endpoint."""

    ok: bool
    static_markdown: str = ""
    historical_bugs_markdown: str = ""
    has_prod_cpp_changes: bool = False
    changed_prod_functions_count: int = 0
    candidate_tests_count: int = 0
    rag_matches_count: int = 0
    analysis_complete: bool = False
    elapsed_s: float = 0.0
    error: str = ""
    candidate_functional_tests: tuple[str, ...] = ()
    candidate_unit_tests: tuple[str, ...] = ()
    candidate_fuzz_targets: tuple[str, ...] = ()
    patch_applied: bool = False


@dataclass(frozen=True, slots=True)
class DynamicVerificationResult:
    """Outcome of running or polling a companion worker /v1/dynamic/jobs verification job."""

    ok: bool
    ran: bool = False
    all_passed: bool = True
    build_ok: bool = True
    compile_error: str = ""
    failure_summary: str = ""
    markdown: str = ""
    summary_line: str = ""
    elapsed_s: float = 0.0
    error: str = ""
    mutation_markdown: str = ""
    coverage_markdown: str = ""
    survivors_count: int = 0
    uncovered_lines_count: int = 0
    timed_out: bool = False
    worker_log_summary: str = ""
    telemetry_summary: str = ""


@dataclass(frozen=True, slots=True)
class StageRequest:
    """Execution request passed to a ReviewerBackend stage."""

    stage_name: str
    mode: Literal["audit", "synthesize", "resolve"]
    system_prompt: str
    user_content: str
    repo_root: Path
    work_dir: Path
    max_rounds: int
    soft_timeout_s: float
    hard_timeout_s: float


@dataclass(frozen=True, slots=True)
class StageResult:
    """Outcome of a single audit or synthesis stage."""

    stage_name: str
    backend_name: str
    model: str
    body: str
    usage: TokenUsage
    elapsed_s: float
    rounds_used: int
    help_wanted: bool
    ok: bool
    error: str = ""


@dataclass(frozen=True, slots=True)
class PullRequestInfo:
    """Minimal pull request metadata needed by the queue poller and pipeline."""

    number: int
    title: str
    url: str
    base_ref: str
    head_ref: str
    base_sha: str
    head_sha: str
    is_cross_repository: bool
    labels: tuple[str, ...] = ()
    body: str = ""


@dataclass(frozen=True, slots=True)
class PreflightResult:
    """Outcome of a zero-token credit/quota preflight check for one backend."""

    backend_name: str
    ok: bool
    summary: str = ""
    reason: str = ""
    retry_after_utc: str = ""
    details: str = ""


@dataclass(frozen=True, slots=True)
class PipelineResult:
    """Final aggregated outcome of the dual-audit + judge pipeline."""

    pr_number: int = 0
    audit_a: StageResult | None = None
    audit_b: StageResult | None = None
    judge: StageResult | None = None
    final_markdown: str = ""
    stats_table: str = ""
    help_wanted: bool = False
    banner: str = ""
    degraded: bool = False
    ok: bool = True
    error: str = ""
    preflight_failed: bool = False
    quota_blocked: bool = False
    test_auditor: StageResult | None = None
    target_compile_failed: bool = False
    target_compile_error: str = ""
    payload: DiffPayload | None = None
    worker_result: WorkerAnalysisResult | None = None
    dynamic_result: DynamicVerificationResult | None = None
    bot_cycle_events: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class PostReviewReport:
    """Outcome of the post-review QA and meta-auditor stage."""

    ok: bool
    verdict: Literal["good", "attention", "flaw"]
    summary_markdown: str
    hygiene_findings: tuple[str, ...] = ()
    model: str = ""
    backend_name: str = ""
    usage: TokenUsage = field(default_factory=TokenUsage)
    elapsed_s: float = 0.0
    rounds_used: int = 0
    report_path: Path | None = None
    error: str = ""
