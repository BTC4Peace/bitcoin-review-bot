"""Windows t64.exe PE wrapper (and POSIX executable) shim for `gh` CLI."""

from __future__ import annotations

import io
import json
import os
import sys
import zipfile
from pathlib import Path
from typing import Any


def build_pe_shim(bin_dir: Path, name: str, main_py_source: str) -> Path:
    """Create <name>.exe (t64.exe PE wrapper on Windows) or <name> (POSIX executable)."""
    bin_dir = Path(bin_dir)
    bin_dir.mkdir(parents=True, exist_ok=True)

    if os.name == "nt":
        import pip._vendor.distlib.scripts as distlib_scripts

        t64_path = Path(distlib_scripts.__file__).parent / "t64.exe"
        if t64_path.is_file():
            exe_path = bin_dir / f"{name}.exe"
            launcher = t64_path.read_bytes()
            shebang = f'#!"{sys.executable}"\r\n'.encode("utf-8")
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("__main__.py", main_py_source.encode("utf-8"))
            exe_path.write_bytes(launcher + shebang + buf.getvalue())
            return exe_path

        py_path = bin_dir / f"{name}_shim_impl.py"
        py_path.write_text(main_py_source, encoding="utf-8")
        cmd_path = bin_dir / f"{name}.cmd"
        cmd_path.write_text(f'@echo off\r\n"{sys.executable}" "{py_path}" %*\r\n', encoding="utf-8")
        return cmd_path

    script_path = bin_dir / name
    script_path.write_text(f"#!{sys.executable}\n{main_py_source}", encoding="utf-8")
    os.chmod(script_path, 0o755)
    return script_path


_GH_MAIN_TEMPLATE = r'''
import json
import os
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

CONFIG_PATH = Path(__CONFIG_PATH__)
LOG_PATH = Path(__LOG_PATH__)


def _log_call(argv, stdin_text, has_token):
    entry = {
        "argv": list(argv),
        "cwd": os.getcwd(),
        "has_gh_token": has_token,
        "stdin": stdin_text,
    }
    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    with LOG_PATH.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry) + "\n")


def _request(base_url, cert_pem, token, method, path, body=None):
    url = base_url.rstrip("/") + "/" + path.lstrip("/")
    headers = {"Accept": "application/json", "User-Agent": "gh-shim/1.0"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = None
    if body is not None:
        if isinstance(body, (dict, list)):
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        elif isinstance(body, str):
            data = body.encode("utf-8")
            headers["Content-Type"] = "application/json"
        else:
            data = body
    ctx = ssl.create_default_context(cafile=cert_pem) if cert_pem else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=15) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, raw
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        return exc.code, raw


def _read_flag(args, flag, default=None):
    if flag in args:
        idx = args.index(flag)
        if idx + 1 < len(args):
            return args[idx + 1]
    for a in args:
        if a.startswith(flag + "="):
            return a.split("=", 1)[1]
    return default


def _read_all_flags(args, flag):
    vals = []
    i = 0
    while i < len(args):
        if args[i] == flag and i + 1 < len(args):
            vals.append(args[i + 1])
            i += 2
        elif args[i].startswith(flag + "="):
            vals.append(args[i].split("=", 1)[1])
            i += 1
        else:
            i += 1
    return vals


def _apply_simple_jq(data, expr):
    if not expr:
        return json.dumps(data)
    expr = expr.strip()
    if expr == "[.[] | select(.isCrossRepository == false)][0].url // empty":
        items = [x for x in data if isinstance(x, dict) and x.get("isCrossRepository") is False]
        return items[0].get("url", "") if items else ""
    if expr == ".url":
        return data.get("url", "") if isinstance(data, dict) else ""
    if expr == ".number":
        return str(data.get("number", "")) if isinstance(data, dict) else ""
    if "[.[] | select(.isCrossRepository == false)]" in expr:
        items = [x for x in data if isinstance(x, dict) and x.get("isCrossRepository") is False]
        return json.dumps(items)
    return json.dumps(data)


def main():
    for _stream in (sys.stdin, sys.stdout, sys.stderr):
        if hasattr(_stream, "reconfigure"):
            _stream.reconfigure(encoding="utf-8", errors="replace")
    cfg = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    base_url = cfg["github_url"]
    cert_pem = cfg.get("cert_pem", "")
    default_repo = cfg.get("default_repo", "BTC4Peace/bitcoin-agentic-workflow")

    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
    argv = sys.argv[1:]
    needs_stdin = False
    for idx, a in enumerate(argv):
        if a in ("--body-file", "--input") and idx + 1 < len(argv) and argv[idx + 1] == "-":
            needs_stdin = True
        elif a in ("--body-file=-", "--input=-"):
            needs_stdin = True
    stdin_text = ""
    if needs_stdin:
        try:
            stdin_text = sys.stdin.read()
        except Exception:
            stdin_text = ""

    _log_call(argv, stdin_text, bool(token))

    if not token:
        sys.stderr.write("gh: GH_TOKEN is not set\n")
        return 1

    if not argv:
        return 0

    cmd = argv[0]
    repo = _read_flag(argv, "--repo", _read_flag(argv, "-R", default_repo))

    if cmd == "pr" and len(argv) >= 2:
        sub = argv[1]
        if sub == "list":
            state = _read_flag(argv, "--state", "open")
            head = _read_flag(argv, "--head")
            lbl = _read_flag(argv, "--label")
            jq_expr = _read_flag(argv, "--jq")
            q = f"state={urllib.parse.quote(state)}"
            if head:
                q += f"&head={urllib.parse.quote(head)}"
            status, raw = _request(base_url, cert_pem, token, "GET", f"/repos/{repo}/pulls?{q}")
            if status >= 400:
                sys.stderr.write(raw + "\n")
                return 1
            items = json.loads(raw)
            out = []
            for item in items:
                item_labels = [x.get("name", "") for x in item.get("labels", [])]
                if lbl and lbl not in item_labels:
                    continue
                out.append({
                    "number": item["number"],
                    "title": item["title"],
                    "url": item["html_url"],
                    "baseRefName": item["base"]["ref"],
                    "headRefName": item["head"]["ref"],
                    "baseRefOid": item["base"]["sha"],
                    "headRefOid": item["head"]["sha"],
                    "isCrossRepository": item.get("isCrossRepository", False),
                    "labels": [{"name": n} for n in item_labels],
                })
            sys.stdout.write(_apply_simple_jq(out, jq_expr) + "\n")
            return 0

        if sub == "view":
            pr_num = argv[2]
            jq_expr = _read_flag(argv, "--jq")
            status, raw = _request(base_url, cert_pem, token, "GET", f"/repos/{repo}/pulls/{pr_num}")
            if status >= 400:
                sys.stderr.write(raw + "\n")
                return 1
            item = json.loads(raw)
            obj = {
                "number": item["number"],
                "title": item["title"],
                "url": item["html_url"],
                "baseRefName": item["base"]["ref"],
                "headRefName": item["head"]["ref"],
                "baseRefOid": item["base"]["sha"],
                "headRefOid": item["head"]["sha"],
                "isCrossRepository": item.get("isCrossRepository", False),
                "labels": item.get("labels", []),
            }
            sys.stdout.write(_apply_simple_jq(obj, jq_expr) + "\n")
            return 0

        if sub == "create":
            base_ref = _read_flag(argv, "--base", "")
            head_ref = _read_flag(argv, "--head", "")
            title = _read_flag(argv, "--title", "")
            body_file = _read_flag(argv, "--body-file")
            body = _read_flag(argv, "--body", "")
            if body_file:
                body = stdin_text if body_file == "-" else Path(body_file).read_text(encoding="utf-8")
            status, raw = _request(
                base_url, cert_pem, token, "POST", f"/repos/{repo}/pulls",
                {"title": title, "body": body, "base": base_ref, "head": head_ref},
            )
            if status >= 400:
                sys.stderr.write(raw + "\n")
                return 1
            item = json.loads(raw)
            sys.stdout.write(item.get("html_url", "") + "\n")
            return 0

        if sub == "comment":
            pr_num = argv[2]
            body_file = _read_flag(argv, "--body-file")
            body = _read_flag(argv, "--body", "")
            if body_file:
                body = stdin_text if body_file == "-" else Path(body_file).read_text(encoding="utf-8")
            status, raw = _request(
                base_url, cert_pem, token, "POST", f"/repos/{repo}/issues/{pr_num}/comments", {"body": body}
            )
            if status >= 400:
                sys.stderr.write(raw + "\n")
                return 1
            return 0

        if sub == "edit":
            pr_num = argv[2]
            add_labels = _read_all_flags(argv, "--add-label")
            rem_labels = _read_all_flags(argv, "--remove-label")
            if add_labels:
                status, raw = _request(
                    base_url, cert_pem, token, "POST", f"/repos/{repo}/issues/{pr_num}/labels", {"labels": add_labels}
                )
                if status >= 400:
                    sys.stderr.write(raw + "\n")
                    return 1
            for lbl in rem_labels:
                enc = urllib.parse.quote(lbl, safe="")
                status, raw = _request(
                    base_url, cert_pem, token, "DELETE", f"/repos/{repo}/issues/{pr_num}/labels/{enc}"
                )
                if status >= 400:
                    sys.stderr.write(raw + "\n")
                    return 1
            return 0

    if cmd == "label" and len(argv) >= 3 and argv[1] == "create":
        lbl_name = argv[2]
        color = _read_flag(argv, "--color", "ededed")
        desc = _read_flag(argv, "--description", "")
        force = "--force" in argv
        status, raw = _request(
            base_url, cert_pem, token, "POST", f"/repos/{repo}/labels",
            {"name": lbl_name, "color": color, "description": desc},
        )
        if status == 422 and force:
            return 0
        if status >= 400:
            sys.stderr.write(raw + "\n")
            return 1
        return 0

    if cmd == "api":
        method = _read_flag(argv, "-X", _read_flag(argv, "--method", None))
        input_arg = _read_flag(argv, "--input")
        jq_expr = _read_flag(argv, "--jq")
        endpoint = ""
        skip_next = False
        for a in argv[1:]:
            if skip_next:
                skip_next = False
                continue
            if a in ("-X", "--method", "--input", "--jq", "-f", "-F", "-H"):
                skip_next = True
                continue
            if a.startswith("-"):
                continue
            endpoint = a
            break
        body = None
        if input_arg:
            raw_in = stdin_text if input_arg == "-" else Path(input_arg).read_text(encoding="utf-8")
            body = raw_in
            if method is None:
                method = "POST"
        if method is None:
            method = "GET"
        if endpoint == "graphql":
            endpoint = "/graphql"
        elif not endpoint.startswith("/"):
            endpoint = "/" + endpoint
        status, raw = _request(base_url, cert_pem, token, method.upper(), endpoint, body)
        if status >= 400:
            sys.stderr.write(raw + "\n")
            return 1
        if jq_expr and raw.strip():
            try:
                sys.stdout.write(_apply_simple_jq(json.loads(raw), jq_expr) + "\n")
            except Exception:
                sys.stdout.write(raw)
        else:
            sys.stdout.write(raw)
        return 0

    sys.stderr.write(f"gh-shim: unsupported command {argv!r}\n")
    return 1


if __name__ == "__main__":
    sys.exit(main())
'''


class GhShim:
    """Manages a compiled gh.exe (or POSIX gh script) + config/log files."""

    def __init__(
        self,
        bin_dir: Path,
        state_dir: Path,
        *,
        github_url: str,
        cert_pem: Path | None = None,
        default_repo: str = "BTC4Peace/bitcoin-agentic-workflow",
    ) -> None:
        self.bin_dir = Path(bin_dir).resolve()
        self.state_dir = Path(state_dir).resolve()
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.config_path = self.state_dir / "gh_shim_config.json"
        self.log_path = self.state_dir / "gh_shim_calls.jsonl"
        self.config_path.write_text(
            json.dumps(
                {
                    "github_url": github_url,
                    "cert_pem": str(cert_pem) if cert_pem else "",
                    "default_repo": default_repo,
                }
            ),
            encoding="utf-8",
        )
        source = (
            _GH_MAIN_TEMPLATE.replace("__CONFIG_PATH__", repr(str(self.config_path)))
            .replace("__LOG_PATH__", repr(str(self.log_path)))
        )
        self.exe_path = build_pe_shim(self.bin_dir, "gh", source)

    def read_calls(self) -> list[dict[str, Any]]:
        if not self.log_path.is_file():
            return []
        lines = self.log_path.read_text(encoding="utf-8").splitlines()
        return [json.loads(line) for line in lines if line.strip()]
