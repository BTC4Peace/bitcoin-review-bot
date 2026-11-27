"""Pure-Python YAML parser, bash/jq/git semantic verifier, and R1 workflow simulator."""

from __future__ import annotations

import json
import re
import ssl
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .git_factory import SeedRepo, run_git


def _strip_yaml_comment(line: str) -> str:
    in_single = False
    in_double = False
    i = 0
    while i < len(line):
        ch = line[i]
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            if i == 0 or line[i - 1] != "\\":
                in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if i == 0 or line[i - 1].isspace():
                return line[:i].rstrip()
        i += 1
    return line.rstrip()


def _parse_scalar(val: str) -> Any:
    val = val.strip()
    if val in ("", "null", "~"):
        return None
    if val == "true":
        return True
    if val == "false":
        return False
    if (val.startswith("'") and val.endswith("'") and len(val) >= 2) or (
        val.startswith('"') and val.endswith('"') and len(val) >= 2
    ):
        inner = val[1:-1]
        if val.startswith("'"):
            return inner.replace("''", "'")
        return inner.replace('\\"', '"').replace("\\n", "\n")
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(x) for x in inner.split(",")]
    if re.fullmatch(r"-?\d+", val):
        return int(val)
    if re.fullmatch(r"-?\d+\.\d+", val):
        return float(val)
    return val


def _split_kv(text: str) -> tuple[str, str] | None:
    in_single = False
    in_double = False
    for idx, ch in enumerate(text):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            if idx == 0 or text[idx - 1] != "\\":
                in_double = not in_double
        elif ch == ":" and not in_single and not in_double:
            if idx + 1 == len(text) or text[idx + 1].isspace():
                key = text[:idx].strip().strip("'\"")
                rest = text[idx + 1 :].strip()
                return key, rest
    return None


def parse_yaml(text: str) -> Any:
    """Parse GitHub Actions YAML subset (mappings, sequences, block scalars) into Python objects."""
    raw_lines = text.splitlines()
    lines: list[tuple[int, str]] = []
    for raw in raw_lines:
        stripped_leading = raw.lstrip(" ")
        if not stripped_leading or stripped_leading.startswith("#"):
            lines.append((len(raw) - len(stripped_leading), ""))
            continue
        indent = len(raw) - len(stripped_leading)
        lines.append((indent, raw[indent:]))

    def _next_nonempty(idx: int) -> int:
        while idx < len(lines):
            _, content = lines[idx]
            cleaned = _strip_yaml_comment(content)
            if cleaned != "":
                return idx
            idx += 1
        return idx

    def _collect_block_scalar(start_idx: int, parent_indent: int, style: str) -> tuple[str, int]:
        idx = start_idx
        block_indent: int | None = None
        collected: list[str] = []
        while idx < len(raw_lines):
            raw = raw_lines[idx]
            if not raw.strip():
                collected.append("")
                idx += 1
                continue
            cur_indent = len(raw) - len(raw.lstrip(" "))
            if cur_indent <= parent_indent:
                break
            if block_indent is None:
                block_indent = cur_indent
            collected.append(raw[min(block_indent, len(raw)) :])
            idx += 1
        while collected and collected[-1] == "":
            collected.pop()
        if style.startswith(">"):
            out = " ".join(line.strip() if line.strip() else "\n" for line in collected)
        else:
            out = "\n".join(collected)
        if not style.endswith("-") and out:
            out += "\n"
        return out, idx

    def _parse_block(idx: int, min_indent: int) -> tuple[Any, int]:
        idx = _next_nonempty(idx)
        if idx >= len(lines):
            return None, idx
        first_indent, first_content = lines[idx]
        first_clean = _strip_yaml_comment(first_content)
        if first_clean.startswith("- ") or first_clean == "-":
            return _parse_seq(idx, first_indent)
        return _parse_map(idx, first_indent)

    def _parse_seq(idx: int, seq_indent: int) -> tuple[list[Any], int]:
        items: list[Any] = []
        while idx < len(lines):
            idx = _next_nonempty(idx)
            if idx >= len(lines):
                break
            cur_indent, content = lines[idx]
            clean = _strip_yaml_comment(content)
            if cur_indent < seq_indent or not (clean.startswith("- ") or clean == "-"):
                break
            after_dash = clean[1:].strip() if clean == "-" else clean[2:].strip()
            if not after_dash:
                val, idx = _parse_block(idx + 1, cur_indent)
                items.append(val)
                continue
            kv = _split_kv(after_dash)
            if kv is not None:
                k, rest = kv
                item_map: dict[str, Any] = {}
                item_indent = cur_indent + 2
                if rest in ("|", "|-", "|+", ">", ">-", ">+"):
                    val, idx = _collect_block_scalar(idx + 1, cur_indent, rest)
                    item_map[k] = val
                elif rest == "":
                    nxt = _next_nonempty(idx + 1)
                    if nxt < len(lines) and lines[nxt][0] > item_indent:
                        val, idx = _parse_block(nxt, item_indent)
                    elif nxt < len(lines) and lines[nxt][0] == item_indent and _strip_yaml_comment(lines[nxt][1]).startswith("-"):
                        val, idx = _parse_block(nxt, cur_indent)
                    else:
                        val, idx = None, idx + 1
                    item_map[k] = val
                else:
                    item_map[k] = _parse_scalar(rest)
                    idx += 1
                # Continue reading sibling keys at item_indent
                while idx < len(lines):
                    nxt = _next_nonempty(idx)
                    if nxt >= len(lines):
                        idx = nxt
                        break
                    ni, nc = lines[nxt]
                    nclean = _strip_yaml_comment(nc)
                    if ni < item_indent or nclean.startswith("- ") or nclean == "-":
                        idx = nxt
                        break
                    if ni > item_indent:
                        break
                    mkv = _split_kv(nclean)
                    if mkv is None:
                        break
                    mk, mrest = mkv
                    if mrest in ("|", "|-", "|+", ">", ">-", ">+"):
                        mval, idx = _collect_block_scalar(nxt + 1, ni, mrest)
                    elif mrest == "":
                        nn = _next_nonempty(nxt + 1)
                        if nn < len(lines) and (
                            lines[nn][0] > ni
                            or (lines[nn][0] == ni and _strip_yaml_comment(lines[nn][1]).startswith("-"))
                        ):
                            mval, idx = _parse_block(nn, ni)
                        else:
                            mval, idx = None, nxt + 1
                    else:
                        mval, idx = _parse_scalar(mrest), nxt + 1
                    item_map[mk] = mval
                items.append(item_map)
            else:
                items.append(_parse_scalar(after_dash))
                idx += 1
        return items, idx

    def _parse_map(idx: int, map_indent: int) -> tuple[dict[str, Any], int]:
        mapping: dict[str, Any] = {}
        while idx < len(lines):
            idx = _next_nonempty(idx)
            if idx >= len(lines):
                break
            cur_indent, content = lines[idx]
            clean = _strip_yaml_comment(content)
            if cur_indent < map_indent:
                break
            if cur_indent > map_indent:
                break
            if clean.startswith("- ") or clean == "-":
                break
            kv = _split_kv(clean)
            if kv is None:
                idx += 1
                continue
            key, rest = kv
            if rest in ("|", "|-", "|+", ">", ">-", ">+"):
                val, idx = _collect_block_scalar(idx + 1, cur_indent, rest)
            elif rest == "":
                nxt = _next_nonempty(idx + 1)
                if nxt < len(lines) and (
                    lines[nxt][0] > cur_indent
                    or (lines[nxt][0] == cur_indent and _strip_yaml_comment(lines[nxt][1]).startswith("-"))
                ):
                    val, idx = _parse_block(nxt, cur_indent)
                else:
                    val, idx = None, nxt
            else:
                val, idx = _parse_scalar(rest), idx + 1
            mapping[key] = val
        return mapping, idx

    parsed, _ = _parse_block(0, 0)
    return parsed if parsed is not None else {}


def eval_existing_pr_jq(pr_list: list[dict[str, Any]]) -> str:
    """Evaluate `[.[] | select(.isCrossRepository == false)][0].url // empty`."""
    for item in pr_list:
        if isinstance(item, dict) and item.get("isCrossRepository") is False:
            url = item.get("url")
            if url:
                return str(url)
    return ""


def eval_upstream_labels_jq(labels: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Evaluate the exact jq label filter/normalization from review-upstream-merges.yml."""
    out: list[dict[str, str]] = []
    for lbl in labels or []:
        if not isinstance(lbl, dict):
            continue
        name = lbl.get("name")
        if not isinstance(name, str) or len(name) == 0:
            continue
        lower = name.lower()
        if lower == "help wanted":
            continue
        if re.match(r"^needs[ -]+backport", lower):
            continue
        raw_color = lbl.get("color") or ""
        color = raw_color if isinstance(raw_color, str) and re.fullmatch(r"[0-9a-fA-F]{6}", raw_color) else "ededed"
        desc_raw = lbl.get("description")
        desc = ("" if desc_raw is None else str(desc_raw))[:100]
        out.append({"name": name, "color": color, "description": desc})
    return out


def extract_rewind_regex(run_script: str) -> str:
    m = re.search(r'"\$REWIND_MERGES"\s*=~\s*(\S+?)(?:\s*\]\]|\s*;|\s|$)', run_script)
    return m.group(1) if m else ""


def validate_rewind_merges_bash_rule(run_script: str, value: str) -> bool:
    regex = extract_rewind_regex(run_script)
    if not regex:
        return False
    return re.fullmatch(regex, value) is not None


def check_bash_balance(script: str) -> tuple[bool, str]:
    """Basic syntactic balance check for bash if/fi, for/done, while/done statements."""
    # Strip single-quoted strings and comments so jq `if ... then ... else ... end` isn't miscounted
    stripped = re.sub(r"'[^']*'", "''", script)
    stripped = re.sub(r'(?m)#.*$', "", stripped)
    tokens = re.findall(r"(?:^|[;\n])\s*(if|fi|for|while|done)\b", stripped)
    if_depth = 0
    loop_depth = 0
    for tok in tokens:
        if tok == "if":
            if_depth += 1
        elif tok == "fi":
            if_depth -= 1
            if if_depth < 0:
                return False, "Unmatched 'fi'"
        elif tok in ("for", "while"):
            loop_depth += 1
        elif tok == "done":
            loop_depth -= 1
            if loop_depth < 0:
                return False, "Unmatched 'done'"
    if if_depth != 0:
        return False, f"Unclosed if/fi (depth={if_depth})"
    if loop_depth != 0:
        return False, f"Unclosed loop/done (depth={loop_depth})"
    return True, ""


def validate_ntfy_step_logic(
    *,
    ntfy_url: str,
    ntfy_topic: str,
    ntfy_token: str,
    created_count: int,
    cert_pem: Path | None = None,
) -> dict[str, Any]:
    """Mirror the bash ntfy step logic from review-upstream-merges.yml and return outcome."""
    if created_count <= 0:
        return {"sent": False, "reason": "created_count_zero"}
    if not ntfy_url or not ntfy_topic:
        return {"sent": False, "reason": "unset"}
    if '"' in ntfy_url or "\\" in ntfy_url or re.search(r"[\s\x00-\x1f\x7f]", ntfy_url):
        return {"sent": False, "reason": "invalid_url_chars"}
    cleaned_url = ntfy_url.rstrip("/")
    if not re.fullmatch(r"https://[^/]+(/.*)?", cleaned_url):
        return {"sent": False, "reason": "non_https_url"}
    cleaned_topic = ntfy_topic.strip("/")
    if not re.fullmatch(r"[A-Za-z0-9._~-]+", cleaned_topic):
        return {"sent": False, "reason": "invalid_topic"}
    if ntfy_token and ('"' in ntfy_token or "\\" in ntfy_token or re.search(r"[\x00-\x1f\x7f]", ntfy_token)):
        return {"sent": False, "reason": "invalid_token"}

    target = f"{cleaned_url}/{cleaned_topic}"
    headers = {"Content-Length": "0"}
    if ntfy_token:
        headers["Authorization"] = f"Bearer {ntfy_token}"
    ctx = ssl.create_default_context(cafile=str(cert_pem)) if cert_pem else None
    req = urllib.request.Request(target, data=b"", headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=10) as resp:
            return {"sent": True, "http_code": resp.status, "exit_code": 0}
    except urllib.error.HTTPError as exc:
        # Fail-soft: workflow exits 0 with warning
        return {"sent": True, "http_code": exc.code, "exit_code": 0, "fail_soft": True}
    except Exception as exc:
        return {"sent": True, "http_code": 0, "exit_code": 0, "fail_soft": True, "error": str(exc)}


@dataclass
class SimulationResult:
    created_count: int
    created_prs: list[dict[str, Any]]
    tracker_sha: str
    ntfy_outcome: dict[str, Any]


def simulate_review_upstream_merges(
    *,
    workflow_path: Path,
    seed_repo: SeedRepo,
    github_url: str,
    owner_repo: str,
    cert_pem: Path,
    ntfy_url: str = "",
    ntfy_topic: str = "",
    ntfy_token: str = "",
    rewind_merges: str = "0",
    queue_label: str = "needs-audit",
) -> SimulationResult:
    """Deterministic Python simulation of review-upstream-merges.yml against real git + mock GitHub + mock ntfy."""
    wf = parse_yaml(workflow_path.read_text(encoding="utf-8"))
    steps = wf["jobs"]["sync-merges"]["steps"]
    create_step = next(s for s in steps if s.get("id") == "create_prs")
    run_script = create_step["run"]

    if not validate_rewind_merges_bash_rule(run_script, rewind_merges):
        raise ValueError(f"Invalid REWIND_MERGES={rewind_merges!r}")

    m_max = re.search(r"MAX_PRS_PER_RUN:\s*(\d+)", json.dumps(create_step.get("env", {})))
    max_prs = int(m_max.group(1)) if m_max else 5

    orig_tracker = run_git(seed_repo.repo_dir, ["rev-parse", "upstream-tracker"]).stdout.strip()
    last_seen = run_git(seed_repo.repo_dir, ["rev-parse", f"{orig_tracker}~{rewind_merges}"]).stdout.strip()
    commits_raw = run_git(
        seed_repo.repo_dir,
        ["rev-list", "--first-parent", "--reverse", f"{last_seen}..master"],
    ).stdout.splitlines()
    commits = [c.strip() for c in commits_raw if c.strip()]

    ctx = ssl.create_default_context(cafile=str(cert_pem))

    def _gh_api(method: str, path: str, body: Any = None) -> tuple[int, Any]:
        url = github_url.rstrip("/") + "/" + path.lstrip("/")
        headers = {"Authorization": "Bearer mock-gh-token", "Accept": "application/json"}
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, context=ctx, timeout=10) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                return resp.status, (json.loads(raw) if raw.strip() else {})
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            return exc.code, raw

    # Ensure queue label
    _gh_api("POST", f"/repos/{owner_repo}/labels", {"name": queue_label, "color": "fbca04", "description": "Queued for local code audit"})

    created_prs: list[dict[str, Any]] = []
    created_count = 0
    tracker_sha = orig_tracker

    def _advance_tracker(target_sha: str) -> None:
        nonlocal tracker_sha
        if target_sha != tracker_sha:
            anc = run_git(seed_repo.repo_dir, ["merge-base", "--is-ancestor", tracker_sha, target_sha], check=False)
            if anc.returncode == 0:
                run_git(seed_repo.repo_dir, ["branch", "-f", "upstream-tracker", target_sha])
                seed_repo.update_server_info()
                tracker_sha = target_sha

    for sha in commits:
        if created_count >= max_prs:
            break
        short_sha = run_git(seed_repo.repo_dir, ["rev-parse", "--short=12", sha]).stdout.strip()
        base_branch = f"review/base-{short_sha}"
        head_branch = f"review/merge-{short_sha}"

        _, open_prs = _gh_api("GET", f"/repos/{owner_repo}/pulls?state=open&head={urllib.parse.quote(head_branch)}")
        existing_url = eval_existing_pr_jq(open_prs if isinstance(open_prs, list) else [])
        if existing_url:
            _advance_tracker(sha)
            continue

        title = run_git(seed_repo.repo_dir, ["log", "-1", "--format=%s", sha]).stdout.rstrip("\r\n")
        pr_title = f"[Review] {title}"
        if len(pr_title) > 256:
            pr_title = pr_title[:253] + "..."
        body = run_git(seed_repo.repo_dir, ["log", "-1", "--format=%b", sha]).stdout.rstrip("\r\n")
        pr_body = f"Upstream commit: https://github.com/bitcoin/bitcoin/commit/{sha}\n\n{body}"
        if len(pr_body) > 65000:
            pr_body = pr_body[:64950] + "\n\n... [commit message truncated]"

        base_sha = run_git(seed_repo.repo_dir, ["rev-parse", f"{sha}^1"]).stdout.strip()
        run_git(seed_repo.repo_dir, ["branch", "-f", base_branch, base_sha])
        run_git(seed_repo.repo_dir, ["branch", "-f", head_branch, sha])
        seed_repo.update_server_info()

        status, pr_obj = _gh_api(
            "POST",
            f"/repos/{owner_repo}/pulls",
            {
                "title": pr_title,
                "body": pr_body,
                "base": base_branch,
                "head": head_branch,
                "base_sha": base_sha,
                "head_sha": sha,
            },
        )
        if status >= 400:
            raise RuntimeError(f"Failed creating PR: {status} {pr_obj}")

        pr_num = int(pr_obj["number"])
        # copy_upstream_labels
        m_up = re.match(r"^Merge\s+(?:bitcoin/bitcoin)?#([0-9]+)(?:[^0-9]|$)", title)
        upstream_pr = m_up.group(1) if m_up else ""
        if not upstream_pr:
            _, cpulls = _gh_api("GET", f"/repos/bitcoin/bitcoin/commits/{sha}/pulls")
            if isinstance(cpulls, list):
                for cp in cpulls:
                    if cp.get("base", {}).get("repo", {}).get("full_name") == "bitcoin/bitcoin":
                        upstream_pr = str(cp.get("number", ""))
                        break
        if upstream_pr.isdigit():
            _, issue_obj = _gh_api("GET", f"/repos/bitcoin/bitcoin/issues/{upstream_pr}")
            raw_labels = issue_obj.get("labels", []) if isinstance(issue_obj, dict) else []
            copied = eval_upstream_labels_jq(raw_labels)
            if copied:
                for lbl in copied:
                    _gh_api("POST", f"/repos/{owner_repo}/labels", lbl)
                _gh_api("POST", f"/repos/{owner_repo}/issues/{pr_num}/labels", {"labels": [x["name"] for x in copied]})

        # attach_queue_label
        _gh_api("POST", f"/repos/{owner_repo}/issues/{pr_num}/labels", {"labels": [queue_label]})
        _advance_tracker(sha)
        created_count += 1
        created_prs.append(pr_obj)

    ntfy_outcome = validate_ntfy_step_logic(
        ntfy_url=ntfy_url,
        ntfy_topic=ntfy_topic,
        ntfy_token=ntfy_token,
        created_count=created_count,
        cert_pem=cert_pem,
    )
    return SimulationResult(
        created_count=created_count,
        created_prs=created_prs,
        tracker_sha=tracker_sha,
        ntfy_outcome=ntfy_outcome,
    )
