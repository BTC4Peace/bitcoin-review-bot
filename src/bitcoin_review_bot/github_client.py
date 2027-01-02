"""Outer-process-only GitHub client (`gh` CLI primary with stdlib HTTPS REST fallback)."""

from __future__ import annotations

import http.client
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from bitcoin_review_bot.backends.base import build_clean_subprocess_env, redact_secrets
from bitcoin_review_bot.config import resolve_secret
from bitcoin_review_bot.http_client import _NoRedirectHandler
from bitcoin_review_bot.models import PullRequestInfo

_OWNER_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_GIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")
_USER_AGENT = "bitcoin-review-bot/0.1"
_MAX_REST_RESPONSE_BYTES = 4 * 1024 * 1024
_PR_JSON_FIELDS = "number,title,url,baseRefName,headRefName,baseRefOid,headRefOid,isCrossRepository,labels"
_RETRYABLE_STATUSES = frozenset({429, 500, 502, 503, 504})
_NON_RETRYABLE_STATUSES = frozenset({400, 401, 403, 404, 422})
_RETRYABLE_REST_ERR_RE = re.compile(
    r"(?:GitHub HTTP (?:429|500|502|503|504)\b|GitHub network error\b)",
    re.IGNORECASE,
)
_HTTP_STATUS_CODE_RE = re.compile(r"\b(?:GitHub HTTP|HTTP)\s+(\d{3})\b", re.IGNORECASE)
_MAX_COMMENT_DEDUP_PAGES = 5
_COMMENT_DEDUP_SINCE_SKEW_S = 300
DISABLE_GH_ENV = "BITCOIN_REVIEW_BOT_DISABLE_GH"

_GH_SUBPROCESS_ALLOWLIST: tuple[str, ...] = (
    "PATH",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "TEMP",
    "TMP",
    "TMPDIR",
    "HOME",
    "USERPROFILE",
    "LANG",
    "LC_ALL",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "GITHUB_API_URL",
    "GITHUB_GRAPHQL_URL",
    "GITHUB_SERVER_URL",
    "GH_HOST",
)

_DEFAULT_LABEL_STYLES: dict[str, tuple[str, str]] = {
    "help wanted": ("008672", "AI audit flagged a bug, risk, or concrete follow-up fix"),
    "audited": ("0e8a16", "Automated review completed"),
    "needs-audit": ("fbca04", "Queued for automated review"),
}


class GitHubClientError(RuntimeError):
    """Raised when outer GitHub CLI/API operations fail."""


class CrossRepositoryError(GitHubClientError):
    """Raised when a cross-repository fork PR is rejected."""


def _validate_owner_repo(owner_repo: str) -> str:
    if not isinstance(owner_repo, str) or not _OWNER_REPO_RE.fullmatch(owner_repo.strip()):
        raise GitHubClientError(f"Invalid owner_repo {owner_repo!r}; expected 'owner/repo'.")
    cleaned = owner_repo.strip()
    owner, repo = cleaned.split("/", 1)
    if owner in (".", "..") or repo in (".", ".."):
        raise GitHubClientError(f"Invalid owner_repo {owner_repo!r}; '.'/'..' disallowed.")
    return cleaned


def _validate_pr_number(pr_number: int) -> int:
    if isinstance(pr_number, bool) or not isinstance(pr_number, int) or pr_number <= 0:
        raise GitHubClientError(f"Invalid PR number: {pr_number!r}")
    return pr_number


def _validate_label_name(name: str) -> str:
    if not isinstance(name, str) or not name.strip():
        raise GitHubClientError(f"Invalid label name: {name!r}")
    if name.lstrip().startswith("-"):
        raise GitHubClientError(f"Label name must not start with '-': {name!r}")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in name):
        raise GitHubClientError(f"Label name contains control characters: {name!r}")
    return name


def _is_safe_branch_ref(ref: Any) -> bool:
    if not isinstance(ref, str):
        return False
    stripped = ref.strip()
    if not stripped or stripped.startswith("-"):
        return False
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in stripped):
        return False
    return True


def _is_valid_sha(sha: Any) -> bool:
    return isinstance(sha, str) and bool(_GIT_SHA_RE.fullmatch(sha.strip()))


def _extract_labels(raw_labels: Any) -> tuple[str, ...]:
    if not isinstance(raw_labels, list):
        return ()
    names: list[str] = []
    for item in raw_labels:
        if isinstance(item, dict):
            name = item.get("name")
            if isinstance(name, str) and name:
                names.append(name)
        elif isinstance(item, str) and item:
            names.append(item)
    return tuple(names)


def _parse_gh_pr_dict(raw: Mapping[str, Any]) -> tuple[PullRequestInfo | None, str]:
    """Parse a `gh pr list`/`gh pr view` JSON object; returns (pr, error_reason)."""
    number = raw.get("number")
    if isinstance(number, bool) or not isinstance(number, int) or number <= 0:
        return None, f"invalid PR number {number!r}"

    is_cross = raw.get("isCrossRepository")
    if not isinstance(is_cross, bool):
        return None, f"missing or non-boolean isCrossRepository on PR #{number}"

    base_ref = raw.get("baseRefName", "")
    head_ref = raw.get("headRefName", "")
    base_sha = raw.get("baseRefOid", "")
    head_sha = raw.get("headRefOid", "")
    if not _is_safe_branch_ref(base_ref) or not _is_safe_branch_ref(head_ref):
        return None, f"invalid branch ref(s) on PR #{number}: base={base_ref!r}, head={head_ref!r}"
    if not _is_valid_sha(base_sha) or not _is_valid_sha(head_sha):
        return None, f"invalid SHA(s) on PR #{number}: base={base_sha!r}, head={head_sha!r}"

    title = raw.get("title", "")
    url = raw.get("url", "")
    labels = _extract_labels(raw.get("labels", []))
    return (
        PullRequestInfo(
            number=number,
            title=str(title) if isinstance(title, str) else "",
            url=str(url) if isinstance(url, str) else "",
            base_ref=str(base_ref).strip(),
            head_ref=str(head_ref).strip(),
            base_sha=str(base_sha).strip(),
            head_sha=str(head_sha).strip(),
            is_cross_repository=is_cross,
            labels=labels,
        ),
        "",
    )


def _parse_rest_pr_dict(raw: Mapping[str, Any], owner_repo: str) -> tuple[PullRequestInfo | None, str]:
    """Parse a GitHub REST `/pulls` JSON object; returns (pr, error_reason)."""
    number = raw.get("number")
    if isinstance(number, bool) or not isinstance(number, int) or number <= 0:
        return None, f"invalid PR number {number!r}"

    base = raw.get("base")
    head = raw.get("head")
    if not isinstance(base, dict) or not isinstance(head, dict):
        return None, f"missing base/head objects on PR #{number}"

    if "isCrossRepository" in raw and isinstance(raw["isCrossRepository"], bool):
        is_cross = raw["isCrossRepository"]
    else:
        head_repo = head.get("repo")
        head_full = head_repo.get("full_name") if isinstance(head_repo, dict) else None
        base_repo = base.get("repo")
        raw_base_full = base_repo.get("full_name") if isinstance(base_repo, dict) else None
        base_full = raw_base_full.strip() if isinstance(raw_base_full, str) and raw_base_full.strip() else owner_repo
        is_cross = not (
            isinstance(head_full, str)
            and bool(head_full.strip())
            and head_full.strip().lower() == base_full.lower()
        )

    base_ref = base.get("ref", "")
    head_ref = head.get("ref", "")
    base_sha = base.get("sha", "")
    head_sha = head.get("sha", "")
    if not _is_safe_branch_ref(base_ref) or not _is_safe_branch_ref(head_ref):
        return None, f"invalid branch ref(s) on PR #{number}: base={base_ref!r}, head={head_ref!r}"
    if not _is_valid_sha(base_sha) or not _is_valid_sha(head_sha):
        return None, f"invalid SHA(s) on PR #{number}: base={base_sha!r}, head={head_sha!r}"

    title = raw.get("title", "")
    url = raw.get("html_url", raw.get("url", ""))
    labels = _extract_labels(raw.get("labels", []))
    return (
        PullRequestInfo(
            number=number,
            title=str(title) if isinstance(title, str) else "",
            url=str(url) if isinstance(url, str) else "",
            base_ref=str(base_ref).strip(),
            head_ref=str(head_ref).strip(),
            base_sha=str(base_sha).strip(),
            head_sha=str(head_sha).strip(),
            is_cross_repository=is_cross,
            labels=labels,
        ),
        "",
    )


def _dedupe_preserve_order(items: Sequence[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        val = _validate_label_name(item)
        if val not in seen:
            seen.add(val)
            out.append(val)
    return out


def _is_non_retryable_gh_error(stderr: str) -> bool:
    low = stderr.lower()
    for code in ("400", "401", "403", "404", "422", "bad credentials", "not found", "unauthorized", "forbidden"):
        if code in low:
            return True
    return False


def is_github_http_status(exc: GitHubClientError, status_code: int) -> bool:
    """Return True if a GitHubClientError represents the given HTTP status code."""
    cause = exc.__cause__
    if isinstance(cause, urllib.error.HTTPError):
        return int(cause.code) == status_code
    match = _HTTP_STATUS_CODE_RE.search(str(exc))
    return bool(match and int(match.group(1)) == status_code)


def is_retryable_github_error(exc: GitHubClientError) -> bool:
    """Return True if a GitHubClientError reflects a transient 429/5xx or network failure."""
    cause = exc.__cause__
    if isinstance(cause, urllib.error.HTTPError):
        return int(cause.code) in _RETRYABLE_STATUSES
    if isinstance(
        cause,
        (
            urllib.error.URLError,
            http.client.HTTPException,
            TimeoutError,
            OSError,
            subprocess.TimeoutExpired,
        ),
    ):
        return True
    msg = str(exc)
    if _is_non_retryable_gh_error(msg):
        return False
    return bool(_RETRYABLE_REST_ERR_RE.search(msg))


@dataclass(slots=True)
class GitHubClient:
    """Outer-only GitHub client (`gh` CLI primary, stdlib HTTPS REST fallback)."""

    owner_repo: str
    token_env: str = "GH_TOKEN"  # noqa: S105
    gh_path: str = ""
    work_dir: Path | None = None
    timeout_s: float = 30.0
    max_retries: int = 3
    retry_backoff_s: float = 1.0

    def __post_init__(self) -> None:
        self.owner_repo = _validate_owner_repo(self.owner_repo)
        if self.max_retries < 1:
            raise GitHubClientError("max_retries must be >= 1.")

    def _resolve_token(self) -> str:
        try:
            return resolve_secret(self.token_env, required=True)
        except Exception as exc:
            raise GitHubClientError(str(exc)) from exc

    def _discover_gh_binary(self) -> str | None:
        if os.environ.get(DISABLE_GH_ENV, "").strip().lower() in ("1", "true", "yes"):
            return None
        if self.gh_path:
            resolved = shutil.which(self.gh_path) or (self.gh_path if Path(self.gh_path).is_file() else None)
            return resolved
        on_path = shutil.which("gh")
        if on_path:
            return on_path
        if os.name == "nt":
            candidates: list[Path] = []
            for env_key, sub_parts in (
                ("ProgramFiles", ("GitHub CLI", "gh.exe")),
                ("ProgramFiles(x86)", ("GitHub CLI", "gh.exe")),
                ("LOCALAPPDATA", ("Programs", "GitHub CLI", "gh.exe")),
            ):
                base_val = os.environ.get(env_key, "").strip()
                if base_val:
                    candidates.append(Path(base_val).joinpath(*sub_parts))
            for cand in candidates:
                if cand.is_file():
                    return str(cand)
        return None

    def _safe_cwd(self) -> Path:
        if self.work_dir is not None:
            self.work_dir.mkdir(parents=True, exist_ok=True)
            return self.work_dir
        return Path(tempfile.gettempdir())

    def _validate_api_url(self, raw: str) -> str:
        cleaned = raw.strip()
        if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
            raise GitHubClientError("GITHUB_API_URL must not contain whitespace or control characters.")
        try:
            parsed = urllib.parse.urlsplit(cleaned)
            host = parsed.hostname
            port = parsed.port
        except ValueError as exc:
            raise GitHubClientError("Invalid GITHUB_API_URL.") from exc
        if (
            parsed.scheme.lower() != "https"
            or not parsed.netloc
            or not host
            or parsed.netloc.startswith("-")
            or host.startswith("-")
        ):
            raise GitHubClientError("Refusing non-HTTPS or hostless GITHUB_API_URL.")
        if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
            raise GitHubClientError("GITHUB_API_URL must not embed userinfo credentials.")
        if port is not None and not (1 <= port <= 65535):
            raise GitHubClientError("GITHUB_API_URL port out of range (1..65535).")
        if "?" in cleaned or "#" in cleaned or parsed.query or parsed.fragment:
            raise GitHubClientError("GITHUB_API_URL must not contain query parameters or fragments.")
        return cleaned.rstrip("/")

    def _build_gh_env(self, token: str) -> dict[str, str]:
        env = build_clean_subprocess_env(
            allowlist_keys=_GH_SUBPROCESS_ALLOWLIST,
            extra_env={"GH_TOKEN": token},
        )
        raw_api = env.get("GITHUB_API_URL", "").strip()
        if raw_api:
            env["GITHUB_API_URL"] = self._validate_api_url(raw_api)
        return env

    def _run_gh(
        self,
        gh_exe: str,
        args: Sequence[str],
        token: str,
        *,
        stdin_text: str | None = None,
        retry: bool = False,
    ) -> str:
        attempts = self.max_retries if retry else 1
        last_err = ""
        cwd = str(self._safe_cwd())
        env = self._build_gh_env(token)

        for attempt in range(1, attempts + 1):
            try:
                proc = subprocess.run(
                    [gh_exe, *args],
                    cwd=cwd,
                    env=env,
                    input=stdin_text,
                    capture_output=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=self.timeout_s,
                    check=False,
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                last_err = redact_secrets(f"gh execution failed ({type(exc).__name__}: {exc})", [token])
                if attempt < attempts:
                    time.sleep(self.retry_backoff_s * attempt)
                    continue
                raise GitHubClientError(last_err) from exc

            if proc.returncode == 0:
                return proc.stdout

            stderr = redact_secrets((proc.stderr or proc.stdout or "").strip(), [token])
            last_err = f"gh exited {proc.returncode}: {stderr}" if stderr else f"gh exited {proc.returncode}"
            if attempt < attempts and not _is_non_retryable_gh_error(stderr):
                time.sleep(self.retry_backoff_s * attempt)
                continue
            raise GitHubClientError(last_err)

        raise GitHubClientError(last_err or "gh command failed")

    def _rest_base_url(self) -> str:
        raw = os.environ.get("GITHUB_API_URL", "").strip() or "https://api.github.com"
        return self._validate_api_url(raw)

    def _rest_request(
        self,
        method: str,
        path: str,
        token: str,
        payload: Any = None,
        *,
        retry: bool = False,
        accept_statuses: Collection[int] = (),
    ) -> tuple[int, str]:
        url = f"{self._rest_base_url()}/{path.lstrip('/')}"
        headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "User-Agent": _USER_AGENT,
        }
        data: bytes | None = None
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"

        cafile = os.environ.get("SSL_CERT_FILE", "").strip() or None
        capath = os.environ.get("SSL_CERT_DIR", "").strip() or None
        ctx = ssl.create_default_context(cafile=cafile, capath=capath)
        opener = urllib.request.build_opener(
            _NoRedirectHandler(),
            urllib.request.HTTPSHandler(context=ctx),
        )

        attempts = self.max_retries if retry else 1
        last_err = ""
        for attempt in range(1, attempts + 1):
            req = urllib.request.Request(url, data=data, headers=headers, method=method)
            try:
                with opener.open(req, timeout=self.timeout_s) as resp:
                    raw = resp.read(_MAX_REST_RESPONSE_BYTES + 1)
                    if len(raw) > _MAX_REST_RESPONSE_BYTES:
                        raise GitHubClientError("GitHub REST response exceeded size limit.")
                    return int(resp.status), raw.decode("utf-8", errors="replace")
            except urllib.error.HTTPError as exc:
                try:
                    err_body = (
                        exc.read(1024).decode("utf-8", errors="replace")
                        if getattr(exc, "fp", None) is not None
                        else str(exc.reason)
                    )
                finally:
                    try:
                        exc.close()
                    except Exception:
                        pass
                if exc.code in accept_statuses:
                    return int(exc.code), err_body
                safe_body = redact_secrets(err_body.strip(), [token])
                last_err = f"GitHub HTTP {exc.code}: {safe_body}"
                if exc.code in _RETRYABLE_STATUSES and attempt < attempts:
                    time.sleep(self.retry_backoff_s * attempt)
                    continue
                raise GitHubClientError(last_err) from exc
            except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as exc:
                last_err = redact_secrets(f"GitHub network error ({type(exc).__name__}: {exc})", [token])
                if attempt < attempts:
                    time.sleep(self.retry_backoff_s * attempt)
                    continue
                raise GitHubClientError(last_err) from exc

        raise GitHubClientError(last_err or "GitHub REST request failed.")

    def list_pending_prs(self, queue_label: str) -> list[PullRequestInfo]:
        """List open non-cross-repository PRs carrying `queue_label`, skipping malformed PRs."""
        lbl = _validate_label_name(queue_label)
        token = self._resolve_token()
        gh_exe = self._discover_gh_binary()

        raw_items: Any
        used_rest = False
        if gh_exe is not None:
            stdout = self._run_gh(
                gh_exe,
                [
                    "pr",
                    "list",
                    "--repo",
                    self.owner_repo,
                    "--state",
                    "open",
                    "--label",
                    lbl,
                    "--limit",
                    "100",
                    "--json",
                    _PR_JSON_FIELDS,
                ],
                token,
                retry=False,
            )
            try:
                raw_items = json.loads(stdout)
            except json.JSONDecodeError as exc:
                raise GitHubClientError(redact_secrets(f"Invalid JSON from gh pr list: {exc}", [token])) from exc
        else:
            used_rest = True
            _, raw_body = self._rest_request(
                "GET",
                f"/repos/{self.owner_repo}/pulls?state=open&per_page=100",
                token,
                retry=False,
            )
            try:
                raw_items = json.loads(raw_body)
            except json.JSONDecodeError as exc:
                raise GitHubClientError(redact_secrets(f"Invalid JSON from GitHub REST pulls: {exc}", [token])) from exc

        if not isinstance(raw_items, list):
            raise GitHubClientError("Expected JSON list when listing pull requests.")

        pending: list[PullRequestInfo] = []
        for item in raw_items:
            if not isinstance(item, dict):
                print("Warning: skipping non-object PR entry from GitHub.", file=sys.stderr)
                continue
            pr, reason = _parse_rest_pr_dict(item, self.owner_repo) if used_rest else _parse_gh_pr_dict(item)
            if pr is None:
                print(redact_secrets(f"Warning: skipping malformed PR ({reason}).", [token]), file=sys.stderr)
                continue
            if pr.is_cross_repository:
                continue
            if lbl not in pr.labels:
                continue
            pending.append(pr)
        return pending

    def get_pr(self, pr_number: int) -> PullRequestInfo:
        """Fetch a single PR by number (caller inspects `is_cross_repository`)."""
        num = _validate_pr_number(pr_number)
        token = self._resolve_token()
        gh_exe = self._discover_gh_binary()

        if gh_exe is not None:
            stdout = self._run_gh(
                gh_exe,
                [
                    "pr",
                    "view",
                    str(num),
                    "--repo",
                    self.owner_repo,
                    "--json",
                    _PR_JSON_FIELDS,
                ],
                token,
                retry=False,
            )
            try:
                raw_obj = json.loads(stdout)
            except json.JSONDecodeError as exc:
                raise GitHubClientError(redact_secrets(f"Invalid JSON from gh pr view: {exc}", [token])) from exc
            if not isinstance(raw_obj, dict):
                raise GitHubClientError("Expected JSON object from gh pr view.")
            pr, reason = _parse_gh_pr_dict(raw_obj)
        else:
            _, raw_body = self._rest_request(
                "GET",
                f"/repos/{self.owner_repo}/pulls/{num}",
                token,
                retry=False,
            )
            try:
                raw_obj = json.loads(raw_body)
            except json.JSONDecodeError as exc:
                raise GitHubClientError(redact_secrets(f"Invalid JSON from GitHub REST pull view: {exc}", [token])) from exc
            if not isinstance(raw_obj, dict):
                raise GitHubClientError("Expected JSON object from GitHub REST pull view.")
            pr, reason = _parse_rest_pr_dict(raw_obj, self.owner_repo)

        if pr is None:
            raise GitHubClientError(redact_secrets(f"Malformed PR #{num}: {reason}", [token]))
        return pr

    def _verify_comment_absent_before_retry(
        self,
        pr_number: int,
        expected_body: str,
        token: str,
        *,
        since_iso: str,
        gh_exe: str | None,
    ) -> str:
        """Check whether an identical comment already landed on GitHub before retrying a POST.

        Returns:
          - "found": an identical comment already exists on pr_number (do not re-POST).
          - "absent": confirmed via a complete 200 list response that no match exists (safe to retry).
          - "uncertain": lookup failed, returned unexpected payload, or truncated (fail closed).
        """
        expected_norm = expected_body.replace("\r\n", "\n").strip()
        since_part = f"&since={urllib.parse.quote(since_iso, safe=':-')}" if since_iso else ""
        for page in range(1, _MAX_COMMENT_DEDUP_PAGES + 1):
            query = f"per_page=100&page={page}{since_part}"
            try:
                if gh_exe is not None:
                    raw = self._run_gh(
                        gh_exe,
                        ["api", f"repos/{self.owner_repo}/issues/{pr_number}/comments?{query}"],
                        token,
                        retry=True,
                    )
                else:
                    status, raw = self._rest_request(
                        "GET",
                        f"/repos/{self.owner_repo}/issues/{pr_number}/comments?{query}",
                        token,
                        retry=True,
                    )
                    if status != 200:
                        return "uncertain"
            except GitHubClientError:
                return "uncertain"

            try:
                items = json.loads(raw)
            except json.JSONDecodeError:
                return "uncertain"
            if not isinstance(items, list):
                return "uncertain"

            for comment_item in items:
                if not isinstance(comment_item, Mapping):
                    continue
                cid = comment_item.get("id")
                if isinstance(cid, bool) or not isinstance(cid, int) or cid <= 0:
                    continue
                item_body = comment_item.get("body")
                if isinstance(item_body, str) and item_body.replace("\r\n", "\n").strip() == expected_norm:
                    return "found"

            if len(items) < 100:
                return "absent"
        return "uncertain"

    def post_pr_comment(self, pr_number: int, body: str) -> None:
        """Post a PR comment via stdin (`--body-file -`) with idempotent transient retries."""
        num = _validate_pr_number(pr_number)
        if not isinstance(body, str) or not body.strip():
            raise GitHubClientError("PR comment body must not be empty.")
        token = self._resolve_token()
        gh_exe = self._discover_gh_binary()
        since_iso = (
            datetime.now(timezone.utc) - timedelta(seconds=_COMMENT_DEDUP_SINCE_SKEW_S)
        ).strftime("%Y-%m-%dT%H:%M:%SZ")

        for attempt in range(1, self.max_retries + 1):
            try:
                if gh_exe is not None:
                    self._run_gh(
                        gh_exe,
                        [
                            "pr",
                            "comment",
                            str(num),
                            "--repo",
                            self.owner_repo,
                            "--body-file",
                            "-",
                        ],
                        token,
                        stdin_text=body,
                        retry=False,
                    )
                else:
                    self._rest_request(
                        "POST",
                        f"/repos/{self.owner_repo}/issues/{num}/comments",
                        token,
                        payload={"body": body},
                        retry=False,
                    )
                return
            except GitHubClientError as exc:
                retryable = (
                    not _is_non_retryable_gh_error(str(exc))
                    if gh_exe is not None
                    else is_retryable_github_error(exc)
                )
                if not retryable:
                    raise
                wait_s = self.retry_backoff_s * attempt if attempt < self.max_retries else self.retry_backoff_s
                if wait_s > 0:
                    time.sleep(wait_s)
                verdict = self._verify_comment_absent_before_retry(
                    num,
                    body,
                    token,
                    since_iso=since_iso,
                    gh_exe=gh_exe,
                )
                if verdict == "found":
                    return
                if verdict == "absent" and attempt < self.max_retries:
                    continue
                raise

    def ensure_label(self, name: str, *, color: str = "", description: str = "") -> None:
        """Ensure a label exists in the target repository."""
        lbl = _validate_label_name(name)
        default_color, default_desc = _DEFAULT_LABEL_STYLES.get(lbl, ("ededed", ""))
        chosen_color = (color or default_color).lstrip("#")
        chosen_desc = description if description else default_desc
        token = self._resolve_token()
        gh_exe = self._discover_gh_binary()

        if gh_exe is not None:
            self._run_gh(
                gh_exe,
                [
                    "label",
                    "create",
                    lbl,
                    "--repo",
                    self.owner_repo,
                    "--color",
                    chosen_color,
                    "--description",
                    chosen_desc,
                    "--force",
                ],
                token,
                retry=True,
            )
        else:
            self._rest_request(
                "POST",
                f"/repos/{self.owner_repo}/labels",
                token,
                payload={"name": lbl, "color": chosen_color, "description": chosen_desc},
                retry=True,
                accept_statuses=(422,),
            )

    def update_pr_labels(
        self,
        pr_number: int,
        *,
        add: Sequence[str] = (),
        remove: Sequence[str] = (),
    ) -> None:
        """Update PR labels via repeated flags, creating missing labels on demand."""
        num = _validate_pr_number(pr_number)
        add_list = _dedupe_preserve_order(add)
        add_set = set(add_list)
        rem_list = [lbl for lbl in _dedupe_preserve_order(remove) if lbl not in add_set]
        if not add_list and not rem_list:
            return

        token = self._resolve_token()
        gh_exe = self._discover_gh_binary()
        if gh_exe is not None:
            args = ["pr", "edit", str(num), "--repo", self.owner_repo]
            for lbl in add_list:
                args.extend(["--add-label", lbl])
            for lbl in rem_list:
                args.extend(["--remove-label", lbl])
            try:
                self._run_gh(gh_exe, args, token, retry=True)
            except GitHubClientError as exc:
                err_low = str(exc).lower()
                if not add_list or any(k in err_low for k in ("401", "403", "unauthorized", "forbidden", "bad credentials")):
                    raise
                for lbl in add_list:
                    self.ensure_label(lbl)
                self._run_gh(gh_exe, args, token, retry=True)
        else:
            if add_list:
                try:
                    self._rest_request(
                        "POST",
                        f"/repos/{self.owner_repo}/issues/{num}/labels",
                        token,
                        payload={"labels": add_list},
                        retry=True,
                    )
                except GitHubClientError as exc:
                    err_low = str(exc).lower()
                    if any(k in err_low for k in ("401", "403", "unauthorized", "forbidden", "bad credentials")):
                        raise
                    for lbl in add_list:
                        self.ensure_label(lbl)
                    self._rest_request(
                        "POST",
                        f"/repos/{self.owner_repo}/issues/{num}/labels",
                        token,
                        payload={"labels": add_list},
                        retry=True,
                    )
            for lbl in rem_list:
                quoted = urllib.parse.quote(lbl, safe="")
                self._rest_request(
                    "DELETE",
                    f"/repos/{self.owner_repo}/issues/{num}/labels/{quoted}",
                    token,
                    retry=True,
                    accept_statuses=(404,),
                )


def list_pending_prs(
    owner_repo: str,
    queue_label: str,
    *,
    token_env: str = "GH_TOKEN",  # noqa: S107
) -> list[PullRequestInfo]:
    """List open non-cross-repository PRs carrying `queue_label`."""
    return GitHubClient(owner_repo=owner_repo, token_env=token_env).list_pending_prs(queue_label)


def get_pr(
    owner_repo: str,
    pr_number: int,
    *,
    token_env: str = "GH_TOKEN",  # noqa: S107
) -> PullRequestInfo:
    """Fetch metadata for a single PR."""
    return GitHubClient(owner_repo=owner_repo, token_env=token_env).get_pr(pr_number)


def post_pr_comment(
    owner_repo: str,
    pr_number: int,
    body: str,
    *,
    token_env: str = "GH_TOKEN",  # noqa: S107
) -> None:
    """Post a review comment on a PR."""
    GitHubClient(owner_repo=owner_repo, token_env=token_env).post_pr_comment(pr_number, body)


def ensure_label(
    owner_repo: str,
    name: str,
    *,
    color: str = "",
    description: str = "",
    token_env: str = "GH_TOKEN",  # noqa: S107
) -> None:
    """Ensure a repository label exists."""
    GitHubClient(owner_repo=owner_repo, token_env=token_env).ensure_label(
        name,
        color=color,
        description=description,
    )


def update_pr_labels(
    owner_repo: str,
    pr_number: int,
    *,
    add: Sequence[str] = (),
    remove: Sequence[str] = (),
    token_env: str = "GH_TOKEN",  # noqa: S107
) -> None:
    """Update labels on a PR."""
    GitHubClient(owner_repo=owner_repo, token_env=token_env).update_pr_labels(
        pr_number,
        add=add,
        remove=remove,
    )


__all__ = [
    "CrossRepositoryError",
    "GitHubClient",
    "GitHubClientError",
    "ensure_label",
    "get_pr",
    "is_github_http_status",
    "is_retryable_github_error",
    "list_pending_prs",
    "post_pr_comment",
    "update_pr_labels",
]
