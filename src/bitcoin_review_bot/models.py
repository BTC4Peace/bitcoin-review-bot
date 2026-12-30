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
    pr_title: str = ""
    pr_body: str = ""
    commit_subjects: tuple[str, ...] = ()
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
    mutation_stage2_untested: int = 0
    mutation_stage2_timed_out: bool = False
    mutation_untested: int = 0
    mutation_aborted: bool = False
    uncovered_lines_count: int = 0
    timed_out: bool = False
    worker_log_summary: str = ""
    telemetry_summary: str = ""
    iwyu_fast_path: bool = False
    comment_only_fast_path: bool = False


@dataclass(frozen=True, slots=True)
class WorkerReproResult:
    """Outcome of running or polling a companion worker /v1/dynamic/verify-repro job."""

    ok: bool = False
    ran: bool = False
    outcome: str = "INCONCLUSIVE"
    mode: str = ""
    target_file: str = ""
    test_case_name: str = ""
    repro_command: str = ""
    crash_signature: str = ""
    deterministic_security_sensitive: bool = False
    deterministic_security_reason: str = ""
    head_compile_ok: bool = True
    head_passed: bool = False
    head_timed_out: bool = False
    head_output_tail: str = ""
    head_error_tail: str = ""
    base_ran: bool = False
    base_compile_ok: bool = True
    base_passed: bool = False
    base_timed_out: bool = False
    base_output_tail: str = ""
    base_error_tail: str = ""
    elapsed_s: float = 0.0
    error: str = ""
    fuzz_target: str = ""
    differential: bool = False
    seed_harvested: bool = False


@dataclass(frozen=True, slots=True)
class ReproFindingResult:
    """Outcome of bounded PoC repro verification for a single candidate finding."""

    finding_title: str
    severity: str
    mode: str = ""
    target_file: str = ""
    test_case_name: str = ""
    test_code: str = ""
    repro_command: str = ""
    outcome: str = "SKIPPED"
    attempts: int = 0
    head_summary: str = ""
    base_summary: str = ""
    crash_signature: str = ""
    security_sensitive: bool = False
    security_reason: str = ""
    elapsed_s: float = 0.0
    fuzz_target: str = ""
    input_b64: str = ""
    input_builder: str = ""
    source: str = "reactive"
    probe_kind: str = ""
    differential: bool = False
    seed_harvested: bool = False


@dataclass(frozen=True, slots=True)
class ReproVerificationSummary:
    """Aggregated Phase 3b repro verification outcome across candidate findings."""

    ran: bool = False
    results: tuple[ReproFindingResult, ...] = ()
    verified_count: int = 0
    disproved_count: int = 0
    pre_existing_count: int = 0
    inconclusive_count: int = 0
    security_hold: bool = False
    security_hold_reasons: tuple[str, ...] = ()
    writer_usage: TokenUsage = field(default_factory=TokenUsage)
    writer_elapsed_s: float = 0.0
    writer_rounds: int = 0
    writer_model: str = ""
    writer_ok: bool = True
    reconcile_usage: TokenUsage = field(default_factory=TokenUsage)
    reconcile_elapsed_s: float = 0.0
    reconcile_rounds: int = 0
    reconcile_ok: bool = True
    total_worker_elapsed_s: float = 0.0
    error: str = ""
    breaker_ran: bool = False
    breaker_probes_planned: int = 0
    breaker_probes_executed: int = 0
    breaker_hits_count: int = 0
    breaker_seeds_harvested: int = 0
    breaker_usage: TokenUsage = field(default_factory=TokenUsage)
    breaker_elapsed_s: float = 0.0
    breaker_rounds: int = 0
    breaker_model: str = ""
    breaker_ok: bool = True
    breaker_error: str = ""


@dataclass(frozen=True, slots=True)
class StageRequest:
    """Execution request passed to a ReviewerBackend stage."""

    stage_name: str
    mode: Literal["audit", "synthesize", "resolve", "repro_json"]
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
    repro_result: ReproVerificationSummary | None = None
    security_hold: bool = False
    security_hold_reason: str = ""
    security_hold_reasons: tuple[str, ...] = ()
    private_repro_path: Path | None = None
    citation_repair: StageResult | None = None
    checklist_auditor: StageResult | None = None
    challenger: StageResult | None = None
    challenge_reconcile: StageResult | None = None
    matched_checklists: tuple[str, ...] = ()
    worker_build: str = ""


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
