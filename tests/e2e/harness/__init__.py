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
from .runner import PROJECT_ROOT, SRC_DIR, E2EWorkspace, PollLoopProcess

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
    "find_openssl",
    "generate_localhost_cert",
    "make_huge_u3_diff_content",
    "make_large_function_file",
    "plant_malicious_git_hooks",
]
