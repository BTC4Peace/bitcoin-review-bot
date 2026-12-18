"""Zero-dependency GitHub App RS256 JWT signing and installation token minting."""

from __future__ import annotations

import base64
import http.client
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from bitcoin_review_bot.backends.base import build_clean_subprocess_env, redact_secrets
from bitcoin_review_bot.http_client import _NoRedirectHandler

_USER_AGENT = "bitcoin-review-bot/0.1"
_MAX_APP_RESPONSE_BYTES = 1024 * 1024
_DEFAULT_API_BASE = "https://api.github.com"
_OWNER_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_OPENSSL_ENV_ALLOWLIST: tuple[str, ...] = (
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
    "OPENSSL_CONF",
    "OPENSSL_MODULES",
)

_WINDOWS_OPENSSL_CANDIDATES: tuple[Path, ...] = (
    Path(r"C:\Program Files\Git\usr\bin\openssl.exe"),
    Path(r"C:\Program Files\Git\mingw64\bin\openssl.exe"),
    Path(r"C:\Program Files (x86)\Git\usr\bin\openssl.exe"),
)


class GitHubAppAuthError(RuntimeError):
    """Raised when GitHub App JWT signing or installation token minting fails."""


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def find_openssl(explicit_path: str = "") -> str:
    """Locate an OpenSSL binary on PATH or standard Git for Windows locations."""
    if explicit_path.strip():
        resolved = shutil.which(explicit_path.strip())
        if resolved:
            return resolved
        candidate = Path(explicit_path.strip()).expanduser()
        if candidate.is_file():
            return str(candidate)
        raise GitHubAppAuthError(f"Configured openssl binary not found: {explicit_path!r}")

    on_path = shutil.which("openssl")
    if on_path:
        return on_path

    if os.name == "nt":
        for cand in _WINDOWS_OPENSSL_CANDIDATES:
            if cand.is_file():
                return str(cand)

    raise GitHubAppAuthError(
        "Could not locate 'openssl' binary for GitHub App RS256 JWT signing. "
        "Install OpenSSL (or Git for Windows) or set direct_sync.openssl_path."
    )


def sign_rs256_jwt(
    client_id: str,
    private_key_path: Path,
    *,
    now: int | None = None,
    ttl_s: int = 540,
    openssl_path: str = "",
) -> str:
    """Create and RS256-sign a GitHub App JWT using the OpenSSL CLI (zero Python deps)."""
    iss = client_id.strip()
    if not iss:
        raise GitHubAppAuthError("GitHub App client_id must not be empty.")
    key_path = Path(private_key_path)
    if not key_path.is_file():
        raise GitHubAppAuthError(f"GitHub App private key file not found: {key_path}")
    if ttl_s <= 0 or ttl_s > 600:
        raise GitHubAppAuthError(f"JWT ttl_s must be in 1..600 (got {ttl_s}).")

    ts = int(time.time()) if now is None else int(now)
    header = _b64url(json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode("utf-8"))
    payload = _b64url(
        json.dumps({"iat": ts - 60, "exp": ts + ttl_s, "iss": iss}, separators=(",", ":")).encode("utf-8")
    )
    signing_input = f"{header}.{payload}".encode("ascii")

    openssl_exe = find_openssl(openssl_path)
    openssl_env = build_clean_subprocess_env(
        allowlist_keys=_OPENSSL_ENV_ALLOWLIST,
        strip_git_config=True,
        strip_python_env=True,
    )
    try:
        proc = subprocess.run(
            [openssl_exe, "dgst", "-sha256", "-sign", str(key_path)],
            input=signing_input,
            env=openssl_env,
            capture_output=True,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise GitHubAppAuthError(f"Failed to run openssl for JWT signing: {exc}") from exc

    if proc.returncode != 0 or not proc.stdout:
        stderr_txt = proc.stderr.decode("utf-8", errors="replace").strip()
        raise GitHubAppAuthError(f"openssl JWT signing failed (rc={proc.returncode}): {stderr_txt}")

    sig_b64 = _b64url(proc.stdout)
    return f"{header}.{payload}.{sig_b64}"


def _validate_api_base_url(raw_url: str) -> str:
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise GitHubAppAuthError("GitHub API base URL must be a non-empty HTTPS URL.")
    cleaned = raw_url.strip()
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise GitHubAppAuthError("GitHub API base URL must not contain whitespace or control characters.")
    try:
        parsed = urllib.parse.urlsplit(cleaned)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise GitHubAppAuthError("GitHub API base URL is not a valid URL.") from exc
    if (
        parsed.scheme.lower() != "https"
        or not parsed.netloc
        or not hostname
        or parsed.netloc.startswith("-")
        or hostname.startswith("-")
    ):
        raise GitHubAppAuthError("Refusing non-HTTPS or hostless GitHub API base URL.")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise GitHubAppAuthError("GitHub API base URL must not embed userinfo credentials.")
    if port is not None and not (1 <= port <= 65535):
        raise GitHubAppAuthError("GitHub API base URL port out of range (1..65535).")
    if "?" in cleaned or "#" in cleaned or parsed.query or parsed.fragment:
        raise GitHubAppAuthError("GitHub API base URL must not contain query parameters or fragments.")
    return cleaned.rstrip("/")


def _validate_target_repo(target_repo: str) -> tuple[str, str]:
    cleaned = str(target_repo or "").strip()
    if not _OWNER_REPO_RE.fullmatch(cleaned):
        raise GitHubAppAuthError(f"Invalid target_repo {target_repo!r}; expected 'owner/repo'.")
    owner, repo_name = cleaned.split("/", 1)
    if owner in (".", "..") or repo_name in (".", ".."):
        raise GitHubAppAuthError(f"Invalid target_repo {target_repo!r}; '.'/'..' disallowed.")
    return cleaned, repo_name


def _build_https_only_opener(ctx: ssl.SSLContext) -> urllib.request.OpenerDirector:
    """Build an OpenerDirector permitting ONLY HTTPS requests with redirects refused."""
    opener = urllib.request.OpenerDirector()
    opener.add_handler(urllib.request.HTTPSHandler(context=ctx))
    opener.add_handler(_NoRedirectHandler())
    opener.add_handler(urllib.request.HTTPErrorProcessor())
    opener.add_handler(urllib.request.HTTPDefaultErrorHandler())
    return opener


def _github_app_request(
    method: str,
    url: str,
    bearer_token: str,
    *,
    payload: Mapping[str, Any] | None = None,
    timeout_s: float = 30.0,
    accept_statuses: frozenset[int] = frozenset(),
) -> tuple[int, str]:
    parsed = urllib.parse.urlsplit(url)
    if (
        parsed.scheme.lower() != "https"
        or not parsed.netloc
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
    ):
        raise GitHubAppAuthError("Refusing non-HTTPS or credentialed GitHub App API URL.")

    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {bearer_token}",
        "User-Agent": _USER_AGENT,
        "X-GitHub-Api-Version": "2022-11-28",
    }
    data: bytes | None = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"

    cafile = os.environ.get("SSL_CERT_FILE", "").strip() or None
    capath = os.environ.get("SSL_CERT_DIR", "").strip() or None
    ctx = ssl.create_default_context(cafile=cafile, capath=capath)
    opener = _build_https_only_opener(ctx)
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with opener.open(req, timeout=timeout_s) as resp:
            raw = resp.read(_MAX_APP_RESPONSE_BYTES + 1)
            if len(raw) > _MAX_APP_RESPONSE_BYTES:
                raise GitHubAppAuthError("GitHub App API response exceeded size limit.")
            return int(resp.status), raw.decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        try:
            body = (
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
            return int(exc.code), body
        safe = redact_secrets(body.strip(), [bearer_token])
        raise GitHubAppAuthError(f"GitHub App API HTTP {exc.code}: {safe}") from exc
    except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as exc:
        safe = redact_secrets(f"GitHub App network error ({type(exc).__name__}: {exc})", [bearer_token])
        raise GitHubAppAuthError(safe) from exc


def mint_installation_token(
    client_id: str,
    private_key_path: Path,
    target_repo: str,
    *,
    permissions: Mapping[str, str] | None = None,
    api_base_url: str = _DEFAULT_API_BASE,
    openssl_path: str = "",
    timeout_s: float = 30.0,
) -> tuple[str, str]:
    """Mint a short-lived GitHub App installation token scoped to `target_repo`."""
    cleaned_repo, repo_name = _validate_target_repo(target_repo)
    base = _validate_api_base_url(os.environ.get("GITHUB_API_URL", "").strip() or api_base_url)
    jwt_token = sign_rs256_jwt(client_id, private_key_path, openssl_path=openssl_path)

    _, inst_body = _github_app_request(
        "GET",
        f"{base}/repos/{cleaned_repo}/installation",
        jwt_token,
        timeout_s=timeout_s,
    )
    try:
        inst_data = json.loads(inst_body)
    except json.JSONDecodeError as exc:
        raise GitHubAppAuthError(f"Invalid JSON from GitHub installation lookup: {exc}") from exc

    inst_id = inst_data.get("id") if isinstance(inst_data, dict) else None
    if isinstance(inst_id, bool) or not isinstance(inst_id, int) or inst_id <= 0:
        raise GitHubAppAuthError(f"Missing installation id for {cleaned_repo!r}.")

    perms = dict(permissions) if permissions is not None else {"pull_requests": "write", "issues": "write"}
    _, tok_body = _github_app_request(
        "POST",
        f"{base}/app/installations/{inst_id}/access_tokens",
        jwt_token,
        payload={"repositories": [repo_name], "permissions": perms},
        timeout_s=timeout_s,
    )
    try:
        tok_data = json.loads(tok_body)
    except json.JSONDecodeError as exc:
        raise GitHubAppAuthError(f"Invalid JSON from GitHub access_tokens endpoint: {exc}") from exc

    token = tok_data.get("token") if isinstance(tok_data, dict) else None
    expires_at = str(tok_data.get("expires_at") or "") if isinstance(tok_data, dict) else ""
    if not isinstance(token, str) or not token.strip():
        raise GitHubAppAuthError("GitHub access_tokens response did not include a token.")
    return token.strip(), expires_at


def revoke_installation_token(
    token: str,
    *,
    api_base_url: str = _DEFAULT_API_BASE,
    timeout_s: float = 15.0,
) -> None:
    """Best-effort revocation of a GitHub App installation token."""
    cleaned = token.strip()
    if not cleaned:
        return
    try:
        base = _validate_api_base_url(os.environ.get("GITHUB_API_URL", "").strip() or api_base_url)
        _github_app_request(
            "DELETE",
            f"{base}/installation/token",
            cleaned,
            timeout_s=timeout_s,
            accept_statuses=frozenset({204, 401, 404}),
        )
    except GitHubAppAuthError as exc:
        print(
            f"[github_app] Warning: failed to revoke installation token: {redact_secrets(str(exc), [cleaned])}",
            file=sys.stderr,
            flush=True,
        )


__all__ = [
    "GitHubAppAuthError",
    "find_openssl",
    "mint_installation_token",
    "revoke_installation_token",
    "sign_rs256_jwt",
]
