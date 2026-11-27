"""HTTPS Mock GitHub server (REST + GraphQL + dumb HTTP .git/ serving)."""

from __future__ import annotations

import json
import re
import threading
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from .certs import CertBundle, build_server_ssl_context


@dataclass
class RecordedGitHubRequest:
    method: str
    path: str
    query: str
    headers: dict[str, str]
    body: str


@dataclass
class MockPR:
    number: int
    title: str
    body: str
    base_ref: str
    head_ref: str
    base_sha: str
    head_sha: str
    is_cross_repository: bool = False
    state: str = "open"
    labels: list[str] = field(default_factory=list)
    owner_repo: str = "BTC4Peace/bitcoin-agentic-workflow"


class MockGitHubState:
    def __init__(self, base_url_fn: Any) -> None:
        self.lock = threading.RLock()
        self._base_url_fn = base_url_fn
        self.prs: dict[str, dict[int, MockPR]] = {}
        self.next_pr_num: dict[str, int] = {}
        self.comments: dict[str, dict[int, list[dict[str, Any]]]] = {}
        self.repo_labels: dict[str, dict[str, dict[str, str]]] = {}
        self.git_dirs: dict[str, Path] = {}
        self.upstream_commit_pulls: dict[str, list[dict[str, Any]]] = {}
        self.upstream_issues: dict[int, dict[str, Any]] = {}
        self.requests: list[RecordedGitHubRequest] = []
        self.faults: dict[str, list[tuple[int, str]]] = {}

    def register_git_repo(self, owner_repo: str, git_dir: Path) -> None:
        with self.lock:
            self.git_dirs[owner_repo] = Path(git_dir).resolve()

    def add_pr(
        self,
        *,
        owner_repo: str = "BTC4Peace/bitcoin-agentic-workflow",
        number: int | None = None,
        title: str,
        body: str = "",
        base_ref: str,
        head_ref: str,
        base_sha: str,
        head_sha: str,
        is_cross_repository: bool = False,
        state: str = "open",
        labels: list[str] | None = None,
    ) -> MockPR:
        with self.lock:
            repo_prs = self.prs.setdefault(owner_repo, {})
            if number is None:
                n = self.next_pr_num.get(owner_repo, 1)
                while n in repo_prs:
                    n += 1
                number = n
            self.next_pr_num[owner_repo] = max(self.next_pr_num.get(owner_repo, 1), number + 1)
            pr = MockPR(
                number=number,
                title=title,
                body=body,
                base_ref=base_ref,
                head_ref=head_ref,
                base_sha=base_sha,
                head_sha=head_sha,
                is_cross_repository=is_cross_repository,
                state=state,
                labels=list(labels or []),
                owner_repo=owner_repo,
            )
            repo_prs[number] = pr
            return pr

    def add_comment(
        self,
        owner_repo: str,
        pr_number: int,
        body: str,
        *,
        author: str = "external-attacker",
    ) -> dict[str, Any]:
        with self.lock:
            repo_comments = self.comments.setdefault(owner_repo, {})
            pr_comments = repo_comments.setdefault(pr_number, [])
            entry = {
                "id": len(pr_comments) + 1,
                "body": body,
                "user": {"login": author},
            }
            pr_comments.append(entry)
            return entry

    def get_comments(self, owner_repo: str, pr_number: int) -> list[dict[str, Any]]:
        with self.lock:
            return list(self.comments.get(owner_repo, {}).get(pr_number, []))

    def get_pr(self, owner_repo: str, pr_number: int) -> MockPR | None:
        with self.lock:
            return self.prs.get(owner_repo, {}).get(pr_number)

    def get_pr_labels(self, owner_repo: str, pr_number: int) -> list[str]:
        with self.lock:
            pr = self.prs.get(owner_repo, {}).get(pr_number)
            return list(pr.labels) if pr else []

    def ensure_label(
        self,
        owner_repo: str,
        name: str,
        color: str = "ededed",
        description: str = "",
    ) -> None:
        with self.lock:
            labels = self.repo_labels.setdefault(owner_repo, {})
            labels[name] = {"name": name, "color": color, "description": description}

    def set_upstream_commit_pulls(self, sha: str, pulls: list[dict[str, Any]]) -> None:
        with self.lock:
            self.upstream_commit_pulls[sha] = list(pulls)

    def set_upstream_issue(self, number: int, labels: list[dict[str, Any]]) -> None:
        with self.lock:
            self.upstream_issues[number] = {"number": number, "labels": list(labels)}

    def queue_fault(self, key: str, status: int, body: str = '{"message": "Injected error"}') -> None:
        with self.lock:
            self.faults.setdefault(key, []).append((status, body))

    def pop_fault(self, key: str) -> tuple[int, str] | None:
        with self.lock:
            q = self.faults.get(key)
            if q:
                return q.pop(0)
            return None

    def pr_url(self, pr: MockPR) -> str:
        return f"{self._base_url_fn()}/{pr.owner_repo}/pull/{pr.number}"

    def pr_to_rest(self, pr: MockPR) -> dict[str, Any]:
        head_repo_name = f"attacker/{pr.owner_repo.split('/')[-1]}" if pr.is_cross_repository else pr.owner_repo
        return {
            "number": pr.number,
            "title": pr.title,
            "body": pr.body,
            "state": pr.state,
            "html_url": self.pr_url(pr),
            "url": f"{self._base_url_fn()}/repos/{pr.owner_repo}/pulls/{pr.number}",
            "base": {
                "ref": pr.base_ref,
                "sha": pr.base_sha,
                "repo": {"full_name": pr.owner_repo},
            },
            "head": {
                "ref": pr.head_ref,
                "sha": pr.head_sha,
                "repo": {"full_name": head_repo_name},
            },
            "labels": [{"name": lbl} for lbl in pr.labels],
            "isCrossRepository": pr.is_cross_repository,
        }

    def pr_to_graphql(self, pr: MockPR) -> dict[str, Any]:
        return {
            "number": pr.number,
            "title": pr.title,
            "url": self.pr_url(pr),
            "baseRefName": pr.base_ref,
            "headRefName": pr.head_ref,
            "baseRefOid": pr.base_sha,
            "headRefOid": pr.head_sha,
            "isCrossRepository": pr.is_cross_repository,
            "labels": {"nodes": [{"name": lbl} for lbl in pr.labels]},
        }


def _make_handler(state: MockGitHubState) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_bytes(self, status: int, content_type: str, payload: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            if payload:
                self.wfile.write(payload)

        def _send_json(self, status: int, data: Any) -> None:
            raw = json.dumps(data).encode("utf-8")
            self._send_bytes(status, "application/json; charset=utf-8", raw)

        def _read_body(self) -> str:
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length <= 0:
                return ""
            return self.rfile.read(length).decode("utf-8", errors="replace")

        def _record(self, method: str, path: str, query: str, body: str) -> None:
            with state.lock:
                state.requests.append(
                    RecordedGitHubRequest(
                        method=method,
                        path=path,
                        query=query,
                        headers={k: v for k, v in self.headers.items()},
                        body=body,
                    )
                )

        def _maybe_serve_git(self, path: str) -> bool:
            m = re.match(r"^/([^/]+/[^/]+?)(?:\.git)?/(HEAD|info/.*|objects/.*|refs/.*|packed-refs)$", path)
            if not m:
                return False
            owner_repo = m.group(1)
            rel_path = m.group(2)
            with state.lock:
                git_dir = state.git_dirs.get(owner_repo)
            if git_dir is None:
                self._send_bytes(404, "text/plain", b"Repository not found")
                return True
            target = (git_dir / rel_path).resolve()
            if not target.is_relative_to(git_dir) or not target.is_file():
                self._send_bytes(404, "text/plain", b"Not found")
                return True
            data = target.read_bytes()
            ctype = "text/plain; charset=utf-8" if rel_path in ("HEAD", "info/refs", "packed-refs") else "application/octet-stream"
            self._send_bytes(200, ctype, data)
            return True

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlsplit(self.path)
            path = unquote(parsed.path)
            qs = parse_qs(parsed.query)
            self._record("GET", path, parsed.query, "")

            fault = state.pop_fault(f"GET {path}") or state.pop_fault("GET *")
            if fault:
                self._send_bytes(fault[0], "application/json", fault[1].encode("utf-8"))
                return

            if self._maybe_serve_git(path):
                return

            # Upstream bitcoin/bitcoin endpoints
            m = re.fullmatch(r"/repos/bitcoin/bitcoin/commits/([0-9a-fA-F]+)/pulls", path)
            if m:
                sha = m.group(1)
                with state.lock:
                    pulls = state.upstream_commit_pulls.get(sha, [])
                self._send_json(200, pulls)
                return

            m = re.fullmatch(r"/repos/bitcoin/bitcoin/issues/(\d+)", path)
            if m:
                num = int(m.group(1))
                with state.lock:
                    issue = state.upstream_issues.get(num, {"number": num, "labels": []})
                self._send_json(200, issue)
                return

            # Repo pulls list
            m = re.fullmatch(r"/repos/([^/]+/[^/]+)/pulls", path)
            if m:
                owner_repo = m.group(1)
                want_state = (qs.get("state", ["open"])[0]).lower()
                want_head = qs.get("head", [None])[0]
                with state.lock:
                    prs = list(state.prs.get(owner_repo, {}).values())
                    result = []
                    for pr in prs:
                        if want_state != "all" and pr.state.lower() != want_state:
                            continue
                        if want_head:
                            short_head = want_head.split(":", 1)[-1]
                            if pr.head_ref != short_head and pr.head_ref != want_head:
                                continue
                        result.append(state.pr_to_rest(pr))
                self._send_json(200, result)
                return

            # Single pull
            m = re.fullmatch(r"/repos/([^/]+/[^/]+)/pulls/(\d+)", path)
            if m:
                owner_repo, pr_num = m.group(1), int(m.group(2))
                pr = state.get_pr(owner_repo, pr_num)
                if pr is None:
                    self._send_json(404, {"message": "Not Found"})
                    return
                self._send_json(200, state.pr_to_rest(pr))
                return

            # Issue comments
            m = re.fullmatch(r"/repos/([^/]+/[^/]+)/issues/(\d+)/comments", path)
            if m:
                owner_repo, pr_num = m.group(1), int(m.group(2))
                self._send_json(200, state.get_comments(owner_repo, pr_num))
                return

            # Labels list & single label
            m = re.fullmatch(r"/repos/([^/]+/[^/]+)/labels", path)
            if m:
                owner_repo = m.group(1)
                with state.lock:
                    labels = list(state.repo_labels.get(owner_repo, {}).values())
                self._send_json(200, labels)
                return

            m = re.fullmatch(r"/repos/([^/]+/[^/]+)/labels/(.+)", path)
            if m:
                owner_repo, label_name = m.group(1), m.group(2)
                with state.lock:
                    lbl = state.repo_labels.get(owner_repo, {}).get(label_name)
                if lbl is None:
                    self._send_json(404, {"message": "Not Found"})
                    return
                self._send_json(200, lbl)
                return

            # Matching git refs
            m = re.fullmatch(r"/repos/([^/]+/[^/]+)/git/matching-refs/heads/(.+)", path)
            if m:
                owner_repo, prefix = m.group(1), m.group(2)
                with state.lock:
                    git_dir = state.git_dirs.get(owner_repo)
                ref_map: dict[str, str] = {}
                if git_dir and (git_dir / "refs" / "heads").is_dir():
                    heads_dir = git_dir / "refs" / "heads"
                    for ref_file in heads_dir.rglob("*"):
                        if ref_file.is_file():
                            rel = ref_file.relative_to(heads_dir).as_posix()
                            if rel.startswith(prefix):
                                ref_map[f"refs/heads/{rel}"] = ref_file.read_text().strip()
                if git_dir and (git_dir / "packed-refs").is_file():
                    for line in (git_dir / "packed-refs").read_text(encoding="utf-8", errors="replace").splitlines():
                        line = line.strip()
                        if not line or line.startswith("#") or line.startswith("^"):
                            continue
                        parts = line.split(None, 1)
                        if len(parts) == 2:
                            sha, full_ref = parts
                            if full_ref.startswith("refs/heads/"):
                                rel = full_ref[len("refs/heads/") :]
                                if rel.startswith(prefix) and full_ref not in ref_map:
                                    ref_map[full_ref] = sha
                refs = [{"ref": full_ref, "object": {"sha": sha}} for full_ref, sha in sorted(ref_map.items())]
                self._send_json(200, refs)
                return

            self._send_json(404, {"message": f"Unhandled GET {path}"})

        def do_POST(self) -> None:  # noqa: N802
            parsed = urlsplit(self.path)
            path = unquote(parsed.path)
            body = self._read_body()
            self._record("POST", path, parsed.query, body)

            fault = state.pop_fault(f"POST {path}") or state.pop_fault("POST *")
            if fault:
                self._send_bytes(fault[0], "application/json", fault[1].encode("utf-8"))
                return

            # GraphQL
            if path in ("/graphql", "/api/graphql"):
                try:
                    payload = json.loads(body or "{}")
                except json.JSONDecodeError:
                    self._send_json(400, {"message": "Invalid JSON"})
                    return
                query_text = str(payload.get("query", ""))
                variables = payload.get("variables") or {}
                owner = variables.get("owner", "")
                name = variables.get("name", "")
                if not owner or not name:
                    m_repo = re.search(r'owner\s*:\s*"([^"]+)"\s*,\s*name\s*:\s*"([^"]+)"', query_text)
                    if m_repo:
                        owner, name = m_repo.group(1), m_repo.group(2)
                owner_repo = f"{owner}/{name}" if owner and name else "BTC4Peace/bitcoin-agentic-workflow"

                with state.lock:
                    prs = list(state.prs.get(owner_repo, {}).values())

                # Single PR query if pullRequest(number: ...)
                pr_num_var = variables.get("number")
                m_single = re.search(r"pullRequest\s*\(\s*number\s*:\s*(\d+)", query_text)
                if pr_num_var is not None or m_single:
                    target_num = int(pr_num_var if pr_num_var is not None else m_single.group(1))
                    found = next((p for p in prs if p.number == target_num), None)
                    self._send_json(
                        200,
                        {"data": {"repository": {"pullRequest": state.pr_to_graphql(found) if found else None}}},
                    )
                    return

                nodes = [state.pr_to_graphql(p) for p in prs if p.state.lower() == "open"]
                self._send_json(200, {"data": {"repository": {"pullRequests": {"nodes": nodes}}}})
                return

            # Create PR
            m = re.fullmatch(r"/repos/([^/]+/[^/]+)/pulls", path)
            if m:
                owner_repo = m.group(1)
                data = json.loads(body or "{}")
                pr = state.add_pr(
                    owner_repo=owner_repo,
                    title=data.get("title", ""),
                    body=data.get("body", ""),
                    base_ref=data.get("base", ""),
                    head_ref=data.get("head", ""),
                    base_sha=data.get("base_sha", "0" * 40),
                    head_sha=data.get("head_sha", "0" * 40),
                    is_cross_repository=bool(data.get("isCrossRepository", False)),
                )
                self._send_json(201, state.pr_to_rest(pr))
                return

            # Create PR comment
            m = re.fullmatch(r"/repos/([^/]+/[^/]+)/issues/(\d+)/comments", path)
            if m:
                owner_repo, pr_num = m.group(1), int(m.group(2))
                data = json.loads(body or "{}")
                comment = state.add_comment(owner_repo, pr_num, data.get("body", ""), author="review-bot")
                self._send_json(201, comment)
                return

            # Add labels to issue/PR
            m = re.fullmatch(r"/repos/([^/]+/[^/]+)/issues/(\d+)/labels", path)
            if m:
                owner_repo, pr_num = m.group(1), int(m.group(2))
                data = json.loads(body or "{}")
                if isinstance(data, list):
                    names = [str(x) for x in data]
                else:
                    names = [str(x) for x in data.get("labels", [])]
                with state.lock:
                    pr = state.prs.get(owner_repo, {}).get(pr_num)
                    if pr is None:
                        self._send_json(404, {"message": "Not Found"})
                        return
                    for lbl_name in names:
                        if lbl_name not in pr.labels:
                            pr.labels.append(lbl_name)
                        state.ensure_label(owner_repo, lbl_name)
                    result = [{"name": lbl_name} for lbl_name in pr.labels]
                self._send_json(200, result)
                return

            # Create repo label
            m = re.fullmatch(r"/repos/([^/]+/[^/]+)/labels", path)
            if m:
                owner_repo = m.group(1)
                data = json.loads(body or "{}")
                lbl_name = str(data.get("name", ""))
                if not lbl_name:
                    self._send_json(422, {"message": "Validation Failed"})
                    return
                with state.lock:
                    existing = state.repo_labels.get(owner_repo, {})
                    if lbl_name in existing:
                        self._send_json(
                            422,
                            {"message": "Validation Failed", "errors": [{"code": "already_exists"}]},
                        )
                        return
                    state.ensure_label(
                        owner_repo,
                        lbl_name,
                        color=str(data.get("color", "ededed")),
                        description=str(data.get("description", "")),
                    )
                    created = state.repo_labels[owner_repo][lbl_name]
                self._send_json(201, created)
                return

            self._send_json(404, {"message": f"Unhandled POST {path}"})

        def do_DELETE(self) -> None:  # noqa: N802
            parsed = urlsplit(self.path)
            path = unquote(parsed.path)
            self._record("DELETE", path, parsed.query, "")

            fault = state.pop_fault(f"DELETE {path}") or state.pop_fault("DELETE *")
            if fault:
                self._send_bytes(fault[0], "application/json", fault[1].encode("utf-8"))
                return

            m = re.fullmatch(r"/repos/([^/]+/[^/]+)/issues/(\d+)/labels/(.+)", path)
            if m:
                owner_repo, pr_num, lbl_name = m.group(1), int(m.group(2)), m.group(3)
                with state.lock:
                    pr = state.prs.get(owner_repo, {}).get(pr_num)
                    if pr is None:
                        self._send_json(404, {"message": "Not Found"})
                        return
                    pr.labels = [x for x in pr.labels if x != lbl_name]
                self._send_json(200, [{"name": x} for x in pr.labels])
                return

            m = re.fullmatch(r"/repos/([^/]+/[^/]+)/git/refs/heads/(.+)", path)
            if m:
                owner_repo, branch = m.group(1), m.group(2)
                with state.lock:
                    git_dir = state.git_dirs.get(owner_repo)
                if git_dir:
                    ref_path = (git_dir / "refs" / "heads" / branch).resolve()
                    if ref_path.is_relative_to(git_dir / "refs" / "heads") and ref_path.is_file():
                        ref_path.unlink()
                self._send_bytes(204, "text/plain", b"")
                return

            self._send_json(404, {"message": f"Unhandled DELETE {path}"})

    return Handler


class MockGitHubServer:
    """Managed HTTPS mock GitHub server."""

    def __init__(self, cert_bundle: CertBundle) -> None:
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.cert_bundle = cert_bundle
        self.state = MockGitHubState(lambda: self.url)

    @property
    def port(self) -> int:
        assert self._server is not None
        return int(self._server.server_address[1])

    @property
    def url(self) -> str:
        return f"https://127.0.0.1:{self.port}"

    def start(self) -> MockGitHubServer:
        handler_cls = _make_handler(self.state)
        srv = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
        srv.daemon_threads = True
        srv.socket = build_server_ssl_context(self.cert_bundle).wrap_socket(srv.socket, server_side=True)
        self._server = srv
        self._thread = threading.Thread(target=srv.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None

    def __enter__(self) -> MockGitHubServer:
        return self.start()

    def __exit__(self, *args: object) -> None:
        self.stop()
