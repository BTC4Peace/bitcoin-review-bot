"""Pure-stdlib branch and diff coverage Markdown summary generator.

Reads ``coverage.json`` produced by ``coverage json`` and computes changed-line
diff coverage via ``git diff -U0 <base>..<head>``, formatting Package Summary,
Changed-File Diff Coverage, and Security-Critical Modules tables. Always exits 0.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import re
import subprocess

PACKAGES: tuple[str, ...] = (
    "src/bitcoin_review_bot",
    "companion/bitcoin_audit_worker",
    "fuzzer/bitcoin_fuzz_lab",
)

SECURITY_CRITICAL_MODULES: tuple[str, ...] = (
    "companion/bitcoin_audit_worker/repro_runner.py",
    "src/bitcoin_review_bot/repro_verify.py",
    "src/bitcoin_review_bot/repo_mcp_server.py",
    "src/bitcoin_review_bot/tools.py",
    "src/bitcoin_review_bot/prompt.py",
    "src/bitcoin_review_bot/post_review.py",
    "companion/bitcoin_audit_worker/mutation_runner.py",
)

_DIFF_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


@dataclass(frozen=True)
class FileCoverage:
    rel_path: str
    executed_lines: frozenset[int]
    missing_lines: frozenset[int]
    executed_branches: tuple[tuple[int, int], ...]
    missing_branches: tuple[tuple[int, int], ...]
    covered_lines_count: int
    total_lines_count: int
    covered_branches_count: int
    total_branches_count: int


def normalize_cov_path(raw_path: str, repo_root: Path | None = None) -> str:
    norm = raw_path.replace("\\", "/")
    if repo_root is not None:
        root_norm = repo_root.resolve().as_posix().rstrip("/") + "/"
        if norm.startswith(root_norm):
            return norm[len(root_norm) :]
        # Case-insensitive fallback on Windows paths
        if norm.lower().startswith(root_norm.lower()):
            return norm[len(root_norm) :]
    for prefix in ("src/bitcoin_review_bot/", "companion/bitcoin_audit_worker/", "fuzzer/bitcoin_fuzz_lab/"):
        idx = norm.find(prefix)
        if idx >= 0:
            return norm[idx:]
    return norm.lstrip("./")


def parse_coverage_json(data: dict[str, object], repo_root: Path | None = None) -> dict[str, FileCoverage]:
    raw_files = data.get("files")
    if not isinstance(raw_files, dict):
        return {}

    parsed: dict[str, FileCoverage] = {}
    for raw_path, entry in raw_files.items():
        if not isinstance(raw_path, str) or not isinstance(entry, dict):
            continue
        rel = normalize_cov_path(raw_path, repo_root=repo_root)
        exec_lines = frozenset(int(x) for x in entry.get("executed_lines", []) if isinstance(x, int))
        miss_lines = frozenset(int(x) for x in entry.get("missing_lines", []) if isinstance(x, int))

        exec_branches: list[tuple[int, int]] = []
        for b in entry.get("executed_branches", []):
            if isinstance(b, (list, tuple)) and len(b) >= 2:
                exec_branches.append((int(b[0]), int(b[1])))

        miss_branches: list[tuple[int, int]] = []
        for b in entry.get("missing_branches", []):
            if isinstance(b, (list, tuple)) and len(b) >= 2:
                miss_branches.append((int(b[0]), int(b[1])))

        summary = entry.get("summary")
        if isinstance(summary, dict):
            cov_l = int(summary.get("covered_lines", len(exec_lines)))
            tot_l = int(summary.get("num_statements", len(exec_lines) + len(miss_lines)))
            cov_b = int(summary.get("covered_branches", len(exec_branches)))
            tot_b = int(summary.get("num_branches", len(exec_branches) + len(miss_branches)))
        else:
            cov_l = len(exec_lines)
            tot_l = len(exec_lines) + len(miss_lines)
            cov_b = len(exec_branches)
            tot_b = len(exec_branches) + len(miss_branches)

        parsed[rel] = FileCoverage(
            rel_path=rel,
            executed_lines=exec_lines,
            missing_lines=miss_lines,
            executed_branches=tuple(exec_branches),
            missing_branches=tuple(miss_branches),
            covered_lines_count=cov_l,
            total_lines_count=tot_l,
            covered_branches_count=cov_b,
            total_branches_count=tot_b,
        )
    return parsed


def parse_diff_changed_lines(diff_text: str) -> dict[str, set[int]]:
    changed: dict[str, set[int]] = {}
    current_file: str | None = None

    for raw_line in diff_text.splitlines():
        if raw_line.startswith("+++ "):
            target = raw_line[4:].strip()
            if target == "/dev/null":
                current_file = None
                continue
            if target.startswith("b/"):
                target = target[2:]
            norm = target.replace("\\", "/").lstrip("./")
            if norm.endswith(".py") and any(norm.startswith(f"{pkg}/") for pkg in PACKAGES):
                current_file = norm
            else:
                current_file = None
            continue

        if current_file is None:
            continue

        match = _DIFF_HUNK_RE.match(raw_line)
        if not match:
            continue
        start = int(match.group(1))
        count = int(match.group(2)) if match.group(2) is not None else 1
        if count <= 0:
            continue
        changed.setdefault(current_file, set()).update(range(start, start + count))

    return {path: lines for path, lines in changed.items() if lines}


def get_git_diff_lines(repo_root: Path, base: str, head: str) -> dict[str, set[int]]:
    if not base or base == head:
        return {}
    proc = subprocess.run(
        ["git", "diff", "-U0", f"{base}..{head}"],
        cwd=str(repo_root),
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if proc.returncode != 0:
        return {}
    return parse_diff_changed_lines(proc.stdout)


def format_pct(covered: int, total: int) -> str:
    if total <= 0:
        return "N/A (0/0)"
    pct = 100.0 * covered / total
    return f"{pct:.1f}% ({covered}/{total})"


def format_missed_lines(lines: list[int], limit: int = 8) -> str:
    if not lines:
        return "-"
    sorted_lines = sorted(set(lines))
    ranges: list[str] = []
    start = prev = sorted_lines[0]
    for num in sorted_lines[1:]:
        if num == prev + 1:
            prev = num
        else:
            ranges.append(str(start) if start == prev else f"{start}-{prev}")
            start = prev = num
    ranges.append(str(start) if start == prev else f"{start}-{prev}")
    if len(ranges) > limit:
        return ", ".join(ranges[:limit]) + f", ... (+{len(ranges) - limit} more)"
    return ", ".join(ranges)


def format_missed_branches(branches: list[tuple[int, int]], limit: int = 6) -> str:
    if not branches:
        return "-"
    ordered = sorted(set(branches))
    formatted = [f"{src}->{dst}" for src, dst in ordered[:limit]]
    if len(ordered) > limit:
        formatted.append(f"... (+{len(ordered) - limit} more)")
    return ", ".join(formatted)


def render_coverage_markdown(
    files_cov: dict[str, FileCoverage],
    diff_lines: dict[str, set[int]],
    *,
    base: str = "",
    head: str = "HEAD",
) -> str:
    lines: list[str] = ["## Coverage Summary", ""]

    # 1. Package Summary
    lines.extend(
        [
            "### Package Summary",
            "",
            "| Package | Line Coverage | Branch Coverage |",
            "| --- | ---: | ---: |",
        ]
    )
    for pkg in PACKAGES:
        prefix = f"{pkg}/"
        pkg_files = [fc for path, fc in files_cov.items() if path.startswith(prefix)]
        cov_l = sum(fc.covered_lines_count for fc in pkg_files)
        tot_l = sum(fc.total_lines_count for fc in pkg_files)
        cov_b = sum(fc.covered_branches_count for fc in pkg_files)
        tot_b = sum(fc.total_branches_count for fc in pkg_files)
        lines.append(f"| `{pkg}` | {format_pct(cov_l, tot_l)} | {format_pct(cov_b, tot_b)} |")
    lines.append("")

    # 2. Changed-File Diff Coverage
    diff_label = f"`{base}..{head}`" if base and base != head else "diff"
    lines.append(f"### Changed-File Diff Coverage ({diff_label})")
    lines.append("")
    if not diff_lines:
        lines.append("> No production `.py` lines changed in diff (or base ref unavailable).")
        lines.append("")
    else:
        lines.extend(
            [
                "| File | Diff Line Coverage | Diff Branch Coverage | Missed Lines | Missed Branches |",
                "| --- | ---: | ---: | --- | --- |",
            ]
        )
        for rel_path in sorted(diff_lines.keys()):
            changed = diff_lines[rel_path]
            fc = files_cov.get(rel_path)
            if fc is None:
                lines.append(f"| `{rel_path}` | N/A | N/A | not measured | - |")
                continue
            cov_l = sorted(fc.executed_lines & changed)
            miss_l = sorted(fc.missing_lines & changed)
            cov_b = [b for b in fc.executed_branches if b[0] in changed]
            miss_b = [b for b in fc.missing_branches if b[0] in changed]
            lines.append(
                f"| `{rel_path}` | {format_pct(len(cov_l), len(cov_l) + len(miss_l))} | "
                f"{format_pct(len(cov_b), len(cov_b) + len(miss_b))} | "
                f"{format_missed_lines(miss_l)} | {format_missed_branches(miss_b)} |"
            )
        lines.append("")

    # 3. Security-Critical Modules
    lines.extend(
        [
            "### Security-Critical Modules",
            "",
            "| Module | Line Coverage | Branch Coverage |",
            "| --- | ---: | ---: |",
        ]
    )
    for mod_path in SECURITY_CRITICAL_MODULES:
        fc = files_cov.get(mod_path)
        if fc is None:
            # Fallback match by basename if path prefix differed
            mod_name = Path(mod_path).name
            fc = next((v for k, v in files_cov.items() if Path(k).name == mod_name), None)
        if fc is None:
            lines.append(f"| `{mod_path}` | N/A | N/A |")
        else:
            lines.append(
                f"| `{mod_path}` | {format_pct(fc.covered_lines_count, fc.total_lines_count)} | "
                f"{format_pct(fc.covered_branches_count, fc.total_branches_count)} |"
            )
    lines.append("")

    return "\n".join(lines)


def _write_summary(summary_file: str, markdown: str) -> None:
    if not summary_file:
        return
    out_path = Path(summary_file)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("a", encoding="utf-8") as handle:
        handle.write(markdown)
        if not markdown.endswith("\n"):
            handle.write("\n")


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Generate branch and diff coverage Markdown summary.")
    parser.add_argument("--coverage-json", default="coverage.json", help="Path to coverage.json file.")
    parser.add_argument("--base", default="", help="Base git SHA/ref for diff coverage.")
    parser.add_argument("--head", default="HEAD", help="Head git SHA/ref for diff coverage (default: HEAD).")
    parser.add_argument("--summary-file", default="", help="Optional Markdown summary output file.")
    parser.add_argument("--repo-root", default="", help="Optional repository root override.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    repo_root = Path(args.repo_root).resolve() if args.repo_root else Path(__file__).resolve().parents[1]
    cov_path = Path(args.coverage_json)
    if not cov_path.is_absolute():
        cov_path = repo_root / cov_path

    if not cov_path.is_file():
        md = f"## Coverage Summary\n\n> Coverage file not found: `{args.coverage_json}` (skipped).\n"
        print(md)
        _write_summary(args.summary_file, md)
        return 0

    try:
        raw_data = json.loads(cov_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        md = f"## Coverage Summary\n\n> Failed to parse `{args.coverage_json}`: {exc}\n"
        print(md)
        _write_summary(args.summary_file, md)
        return 0

    if not isinstance(raw_data, dict):
        md = f"## Coverage Summary\n\n> Invalid JSON object in `{args.coverage_json}`.\n"
        print(md)
        _write_summary(args.summary_file, md)
        return 0

    files_cov = parse_coverage_json(raw_data, repo_root=repo_root)
    diff_lines = get_git_diff_lines(repo_root, args.base.strip(), args.head.strip())
    md = render_coverage_markdown(files_cov, diff_lines, base=args.base.strip(), head=args.head.strip())
    print(md)
    _write_summary(args.summary_file, md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
