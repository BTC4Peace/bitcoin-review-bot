"""Opaque-box E2E test harness package."""

from .agy_shim import AgyShim
from .certs import CertBundle, build_client_ssl_context, build_server_ssl_context, find_openssl, generate_localhost_cert
from .gh_shim import GhShim, build_pe_shim
from .git_factory import (
    PRBranchPair,
    SeedRepo,
    make_huge_u3_diff_content,
    make_large_function_file,
    plant_malicious_git_hooks,
)
from .mock_deepseek import DeepSeekTurn, MockDeepSeekServer
from .mock_github import MockGitHubServer, MockPR
from .runner import PROJECT_ROOT, SRC_DIR, E2EWorkspace, PollLoopProcess, resolve_r1_repo_dir
from .workflow_verifier import (
    check_bash_balance,
    eval_existing_pr_jq,
    eval_upstream_labels_jq,
    extract_rewind_regex,
    parse_yaml,
    simulate_review_upstream_merges,
    validate_rewind_merges_bash_rule,
)

__all__ = [
    "AgyShim",
    "CertBundle",
    "DeepSeekTurn",
    "E2EWorkspace",
    "GhShim",
    "MockDeepSeekServer",
    "MockGitHubServer",
    "MockPR",
    "PROJECT_ROOT",
    "PRBranchPair",
    "PollLoopProcess",
    "SRC_DIR",
    "SeedRepo",
    "build_client_ssl_context",
    "build_pe_shim",
    "build_server_ssl_context",
    "check_bash_balance",
    "eval_existing_pr_jq",
    "eval_upstream_labels_jq",
    "extract_rewind_regex",
    "find_openssl",
    "generate_localhost_cert",
    "make_huge_u3_diff_content",
    "make_large_function_file",
    "parse_yaml",
    "plant_malicious_git_hooks",
    "resolve_r1_repo_dir",
    "simulate_review_upstream_merges",
    "validate_rewind_merges_bash_rule",
]
