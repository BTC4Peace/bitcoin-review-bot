"""Unit tests for bitcoin_review_bot.tools."""

from __future__ import annotations

import stat
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from bitcoin_review_bot.tools import (
    MAX_FILE_BYTES,
    MAX_GREP_MATCHES_PER_FILE,
    MAX_GREP_TOTAL_MATCHES,
    MAX_LIST_DIR_ENTRIES,
    MAX_READ_LINES,
    execute_tool,
    resolve_repo_path,
    tool_grep_code,
    tool_list_dir,
    tool_read_file,
    truncate_bytes,
)


class ToolsTests(unittest.TestCase):
    def test_resolve_repo_path_blocks_escapes_git_drive_flags_and_nul(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            (root / "src").mkdir(parents=True)
            (root / ".git").mkdir()
            (root / ".git" / "config").write_text("[core]\n", encoding="utf-8")
            (root / "src" / "main.cpp").write_text("int main() {}\n", encoding="utf-8")

            bad_paths = [
                "",
                "   ",
                "../outside.txt",
                "src/../../outside.txt",
                "/etc/passwd",
                "\\windows\\system.ini",
                "C:\\secret.txt",
                "C:secret.txt",
                "-evilflag",
                " -flag",
                "src/main.cpp\x00.txt",
                ".git/config",
                ".GIT/HEAD",
                "src/.git/index",
                "src\\.GiT\\objects",
            ]
            for bad in bad_paths:
                with self.subTest(bad=bad):
                    with self.assertRaises(ValueError):
                        resolve_repo_path(root, bad)

            good = resolve_repo_path(root, "src/main.cpp")
            self.assertEqual(good, (root / "src" / "main.cpp").resolve())

    def test_resolve_repo_path_blocks_symlinks_and_reparse_points(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo = base / "repo"
            repo.mkdir()
            outside = base / "secret.txt"
            outside.write_text("SECRET", encoding="utf-8")
            (repo / "real.txt").write_text("REAL", encoding="utf-8")

            link_path = repo / "link.txt"
            try:
                link_path.symlink_to(outside)
                with self.assertRaises(ValueError):
                    resolve_repo_path(repo, "link.txt")
                listing = tool_list_dir(repo, {"path": "."})
                self.assertNotIn("link.txt", listing)
                grep_out = tool_grep_code(repo, {"pattern": "SECRET"})
                self.assertEqual(grep_out, "No matches found.")
            except OSError:
                # On Windows without symlink privilege, verify reparse point attribute detection via mock
                fake_stat = mock.MagicMock()
                fake_stat.st_file_attributes = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
                with (
                    mock.patch("bitcoin_review_bot.tools.stat.FILE_ATTRIBUTE_REPARSE_POINT", 0x400, create=True),
                    mock.patch.object(Path, "lstat", return_value=fake_stat),
                ):
                    with self.assertRaises(ValueError):
                        resolve_repo_path(repo, "real.txt")

    def test_tool_read_file_slicing_limits_binary_and_truncation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "sub").mkdir()
            lines = [f"line_{i:03d}" for i in range(1, 351)]
            (repo / "sub" / "many.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")

            out = tool_read_file(repo, {"path": "sub/many.txt", "start_line": 10, "end_line": 500})
            self.assertIn(f"# sub/many.txt (lines 10-{10 + MAX_READ_LINES - 1} of 350)", out)
            self.assertIn("10: line_010", out)
            self.assertIn(f"{10 + MAX_READ_LINES - 1}: line_{10 + MAX_READ_LINES - 1:03d}", out)
            self.assertNotIn(f"{10 + MAX_READ_LINES}:", out)

            eof_out = tool_read_file(repo, {"path": "sub/many.txt", "start_line": 400})
            self.assertIn("past EOF", eof_out)

            with self.assertRaises(TypeError):
                tool_read_file(repo, {"path": "sub/many.txt", "start_line": True})

            (repo / "bin.dat").write_bytes(b"abc\x00def")
            self.assertIn("binary", tool_read_file(repo, {"path": "bin.dat"}).lower())

            (repo / "big.txt").write_bytes(b"x" * (MAX_FILE_BYTES + 1))
            self.assertIn("5 MB read limit", tool_read_file(repo, {"path": "big.txt"}))

            self.assertIn("directory", tool_read_file(repo, {"path": "sub"}))
            self.assertIn("not found", tool_read_file(repo, {"path": "missing.txt"}))

            # UTF-8 byte truncation
            multibyte = ("é" * 5000) + "\n"
            (repo / "utf8.txt").write_text(multibyte, encoding="utf-8")
            trunc = truncate_bytes(multibyte, 500)
            self.assertLessEqual(len(trunc.encode("utf-8")), 500)
            self.assertIn("[truncated]", trunc)

    def test_tool_grep_code_fixed_regex_caps_and_safety(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / ".git").mkdir()
            (repo / ".git" / "config").write_text("NEEDLE_IN_GIT\n", encoding="utf-8")
            (repo / "src").mkdir()
            (repo / "src" / "a.cpp").write_text("int CheckLock() { return 1; }\n--open-files-in-pager=calc\n", encoding="utf-8")
            (repo / "src" / "bin.dat").write_bytes(b"\x00CheckLock\x00")

            res_fixed = tool_grep_code(repo, {"pattern": "CheckLock", "path": "src"})
            self.assertEqual(res_fixed, "src/a.cpp:1:int CheckLock() { return 1; }")

            res_flag = tool_grep_code(repo, {"pattern": "--open-files-in-pager=calc"})
            self.assertEqual(res_flag, "src/a.cpp:2:--open-files-in-pager=calc")

            res_regex = tool_grep_code(repo, {"pattern": r"Check[A-Z]\w+\(\)", "regex": True})
            self.assertIn("src/a.cpp:1:", res_regex)

            bad_regex = tool_grep_code(repo, {"pattern": "[unclosed", "regex": True})
            self.assertIn("invalid regex", bad_regex)

            self.assertEqual(tool_grep_code(repo, {"pattern": "NEEDLE_IN_GIT"}), "No matches found.")

            # Test per-file cap (30) and total cap (120)
            many_lines = "\n".join(f"HIT_{i}" for i in range(50))
            for idx in range(6):
                (repo / "src" / f"f{idx}.txt").write_text(many_lines, encoding="utf-8")
            capped = tool_grep_code(repo, {"pattern": "HIT_", "path": "src"})
            hit_lines = [ln for ln in capped.splitlines() if ln.startswith("src/f")]
            self.assertEqual(len(hit_lines), MAX_GREP_TOTAL_MATCHES)
            self.assertIn("[more matches omitted]", capped)
            f0_lines = [ln for ln in hit_lines if ln.startswith("src/f0.txt:")]
            self.assertEqual(len(f0_lines), MAX_GREP_MATCHES_PER_FILE)

    def test_tool_list_dir_and_execute_tool(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / ".git").mkdir()
            (repo / "empty").mkdir()
            self.assertEqual(tool_list_dir(repo, {"path": "empty"}), "(empty directory)")

            (repo / "b_dir").mkdir()
            (repo / "a_file.txt").write_text("hi\n", encoding="utf-8")
            listing = tool_list_dir(repo, {})
            self.assertEqual(listing, "a_file.txt\nb_dir/\nempty/")

            many_dir = repo / "many"
            many_dir.mkdir()
            for idx in range(MAX_LIST_DIR_ENTRIES + 5):
                (many_dir / f"item_{idx:03d}.txt").write_text("x", encoding="utf-8")
            capped_list = tool_list_dir(repo, {"path": "many"})
            self.assertIn(f"... [truncated at {MAX_LIST_DIR_ENTRIES} entries]", capped_list)

            self.assertIn("a_file.txt", execute_tool(repo, "list_dir", None))
            self.assertIn("1: hi", execute_tool(repo, "read_file", '{"path": "a_file.txt"}'))
            self.assertIn("invalid tool JSON", execute_tool(repo, "read_file", "{bad"))
            self.assertIn("must be a JSON object", execute_tool(repo, "read_file", "[1,2]"))
            self.assertIn("unknown tool", execute_tool(repo, "shell_exec", {}))
            self.assertIn("Error: Path escapes", execute_tool(repo, "read_file", {"path": "../secret"}))

    def test_execute_tool_rejects_nonfinite_json_and_non_int_line_bounds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "ok.txt").write_text("line1\nline2\n", encoding="utf-8")

            for payload in (
                '{"path": "ok.txt", "start_line": Infinity}',
                '{"path": "ok.txt", "end_line": -Infinity}',
                '{"path": "ok.txt", "start_line": NaN}',
            ):
                with self.subTest(payload=payload):
                    out = execute_tool(repo, "read_file", payload)
                    self.assertTrue(out.startswith("Error:"), msg=out)

            for bad_val in (float("inf"), float("-inf"), float("nan"), 1.5, "2"):
                with self.subTest(bad_val=bad_val):
                    out_direct = tool_read_file(repo, {"path": "ok.txt", "start_line": bad_val})
                    self.assertEqual(out_direct, "Error: start_line/end_line must be integers.")
                    out_exec = execute_tool(repo, "read_file", {"path": "ok.txt", "end_line": bad_val})
                    self.assertEqual(out_exec, "Error: start_line/end_line must be integers.")

    def test_tool_grep_code_enforces_timeout_against_single_file_redos(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "redos.txt").write_text(("a" * 28) + "c\n", encoding="utf-8")
            with mock.patch("bitcoin_review_bot.tools.GREP_TIMEOUT_SECONDS", 0.4):
                t0 = time.monotonic()
                out = tool_grep_code(
                    repo,
                    {"pattern": r"^(a+)+b$", "regex": True, "path": "redos.txt"},
                )
                elapsed = time.monotonic() - t0
            self.assertEqual(out, "Error: grep timed out.")
            self.assertLess(elapsed, 2.0)

    def test_resolve_repo_path_and_read_file_boundaries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp).resolve()
            sub = repo / "sub"
            sub.mkdir()
            ok = sub / "ok.txt"
            ok.write_text("\n".join(f"line {i}" for i in range(1, 251)) + "\n", encoding="utf-8")

            # Empty path segments ('//') and '.' segments normalize cleanly
            self.assertEqual(resolve_repo_path(repo, "./sub//ok.txt"), ok)
            # In-repo '..' is allowed; escaping root is rejected
            self.assertEqual(resolve_repo_path(repo, "sub/../sub/ok.txt"), ok)
            with self.assertRaises(ValueError):
                resolve_repo_path(repo, "../escape.txt")
            with self.assertRaises(ValueError):
                resolve_repo_path(repo, "sub/../../escape.txt")

            # Nonexistent path inside repo returns path without failing
            missing = resolve_repo_path(repo, "sub/does_not_exist.txt")
            self.assertEqual(missing, repo / "sub" / "does_not_exist.txt")

            # Default read window is 200 lines (start + 199)
            out_default = tool_read_file(repo, {"path": "sub/ok.txt"})
            self.assertIn("(lines 1-200 of 250)", out_default)
            self.assertIn("200: line 200", out_default)
            self.assertNotIn("201: line 201", out_default)

            # end_line < start_line clamps to single line at start_line
            out_clamped = tool_read_file(repo, {"path": "sub/ok.txt", "start_line": 10, "end_line": 5})
            self.assertIn("(lines 10-10 of 250)", out_clamped)
            self.assertIn("10: line 10", out_clamped)

            # Exact MAX_FILE_BYTES boundary allowed; MAX_FILE_BYTES + 1 rejected
            small = repo / "exact.txt"
            small.write_bytes(b"A" * 64)
            with mock.patch("bitcoin_review_bot.tools.MAX_FILE_BYTES", 64):
                ok_exact = tool_read_file(repo, {"path": "exact.txt"})
                self.assertIn("1: " + ("A" * 64), ok_exact)
            small.write_bytes(b"A" * 65)
            with mock.patch("bitcoin_review_bot.tools.MAX_FILE_BYTES", 64):
                over_limit = tool_read_file(repo, {"path": "exact.txt"})
                self.assertIn("read limit", over_limit)


if __name__ == "__main__":
    unittest.main()
