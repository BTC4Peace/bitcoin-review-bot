"""Unit tests for bitcoin_review_bot.version."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import unittest
from unittest import mock

from bitcoin_review_bot import __version__
from bitcoin_review_bot import version as mod


def _can_create_symlinks(base_dir: Path) -> bool:
    target = base_dir / "_sym_target.txt"
    link = base_dir / "_sym_link.txt"
    target.write_text("x", encoding="utf-8")
    try:
        link.symlink_to(target)
        return True
    except (OSError, NotImplementedError):
        return False
    finally:
        link.unlink(missing_ok=True)
        target.unlink(missing_ok=True)


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


class VersionModuleTests(unittest.TestCase):
    def tearDown(self) -> None:
        mod.clear_build_info_cache()

    def test_sanitizers_accept_valid_and_reject_malformed_inputs(self) -> None:
        self.assertEqual(mod._sanitize_git_sha("  ABCDEF1  "), "abcdef1")
        self.assertEqual(mod._sanitize_git_sha("23763b9\n"), "23763b9")
        self.assertEqual(mod._sanitize_git_sha("0123456789abcdef" * 2 + "01234567"), ("0123456789abcdef" * 2 + "01234567"))
        self.assertEqual(mod._sanitize_git_sha("23763B9-dirty"), "23763b9-dirty")

        for bad_sha in ("", "123456", "a" * 41, "zzzzzzz", "23763b9-DIRTY", "23763b9;id", "23763b9\nextra", None, 1234567):
            self.assertEqual(mod._sanitize_git_sha(bad_sha), "", msg=f"bad_sha={bad_sha!r}")

        self.assertEqual(mod._sanitize_src_sha("A1B2C3D4E5F6"), "a1b2c3d4e5f6")
        for bad_src in ("", "a1b2c3d4e5f", "a1b2c3d4e5f67", "g1b2c3d4e5f6", None, 123):
            self.assertEqual(mod._sanitize_src_sha(bad_src), "", msg=f"bad_src={bad_src!r}")

        self.assertEqual(mod._sanitize_built_at(" 2026-12-29T01:30:00Z "), "2026-12-29T01:30:00Z")
        for bad_ts in (
            "",
            "2026-12-29T01:30:00+00:00",
            "2026-12-29 01:30:00Z",
            "2026-13-01T00:00:00Z",
            "2026-02-30T00:00:00Z",
            "not-a-timestamp",
            None,
            42,
        ):
            self.assertEqual(mod._sanitize_built_at(bad_ts), "", msg=f"bad_ts={bad_ts!r}")

    def test_compute_source_fingerprint_deterministic_crlf_lf_and_exclusions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pkg_lf = root / "pkg_lf"
            pkg_crlf = root / "pkg_crlf"
            for pkg, nl in ((pkg_lf, b"\n"), (pkg_crlf, b"\r\n")):
                (pkg / "sub").mkdir(parents=True)
                (pkg / "__init__.py").write_bytes(b"__version__ = '0.1.0'" + nl)
                (pkg / "sub" / "mod.py").write_bytes(b"def f():" + nl + b"    return 1" + nl)
                (pkg / "sub" / "guide.md").write_bytes(b"# Guide" + nl + b"Body" + nl)

            fp_lf = mod.compute_source_fingerprint(pkg_lf)
            fp_crlf = mod.compute_source_fingerprint(pkg_crlf)
            self.assertRegex(fp_lf, r"^[0-9a-f]{12}$")
            self.assertEqual(fp_lf, fp_crlf)

            # Ignored artifacts do not change fingerprint
            (pkg_lf / "__pycache__").mkdir()
            (pkg_lf / "__pycache__" / "mod.cpython-312.pyc").write_bytes(b"\x00\x01")
            (pkg_lf / "__pycache__" / "ignored.py").write_text("x = 1\n", encoding="utf-8")
            (pkg_lf / "pkg.egg-info").mkdir()
            (pkg_lf / "pkg.egg-info" / "PKG-INFO.md").write_text("# ignored\n", encoding="utf-8")
            (pkg_lf / "_build_info.json").write_text('{"src_sha":"000000000000"}\n', encoding="utf-8")
            (pkg_lf / "notes.txt").write_text("ignored txt\n", encoding="utf-8")
            self.assertEqual(mod.compute_source_fingerprint(pkg_lf), fp_lf)

            # Symlinks inside package are skipped when supported
            if _can_create_symlinks(root):
                outside = root / "outside.py"
                outside.write_text("SECRET = 1\n", encoding="utf-8")
                (pkg_lf / "linked.py").symlink_to(outside)
                self.assertEqual(mod.compute_source_fingerprint(pkg_lf), fp_lf)

            # Editing a .md file changes fingerprint
            (pkg_lf / "sub" / "guide.md").write_text("# Guide\nEdited\n", encoding="utf-8")
            fp_md_edit = mod.compute_source_fingerprint(pkg_lf)
            self.assertNotEqual(fp_md_edit, fp_lf)

            # Editing a .py file changes fingerprint
            (pkg_lf / "sub" / "mod.py").write_text("def f():\n    return 2\n", encoding="utf-8")
            fp_py_edit = mod.compute_source_fingerprint(pkg_lf)
            self.assertNotEqual(fp_py_edit, fp_md_edit)

            # Missing or empty directory returns empty string
            self.assertEqual(mod.compute_source_fingerprint(root / "does_not_exist"), "")
            empty_dir = root / "empty"
            empty_dir.mkdir()
            self.assertEqual(mod.compute_source_fingerprint(empty_dir), "")

    def test_write_and_read_baked_build_info_sanitization_and_rejections(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pkg = root / "pkg"
            pkg.mkdir()
            (pkg / "app.py").write_text("x = 1\n", encoding="utf-8")

            info = mod.write_build_info(
                package_dir=pkg,
                git_sha="ABCDEF1-dirty",
                built_at="2026-12-29T01:30:00Z",
            )
            self.assertEqual(info.version, __version__)
            self.assertEqual(info.git_sha, "abcdef1-dirty")
            self.assertEqual(info.src_sha, mod.compute_source_fingerprint(pkg))
            self.assertEqual(info.built_at, "2026-12-29T01:30:00Z")
            self.assertEqual(
                info.to_dict(),
                {
                    "version": __version__,
                    "git_sha": "abcdef1-dirty",
                    "src_sha": info.src_sha,
                    "built_at": "2026-12-29T01:30:00Z",
                },
            )

            baked_path = pkg / "_build_info.json"
            self.assertTrue(baked_path.is_file())
            if os.name == "posix":
                mode = stat.S_IMODE(baked_path.stat().st_mode)
                self.assertEqual(mode, 0o644)

            baked = mod.read_baked_build_info(pkg)
            self.assertEqual(baked["version"], __version__)
            self.assertEqual(baked["git_sha"], "abcdef1-dirty")
            self.assertEqual(baked["src_sha"], info.src_sha)
            self.assertEqual(baked["built_at"], "2026-12-29T01:30:00Z")

            # Invalid git_sha / built_at passed to write_build_info are sanitized / defaulted
            info_default = mod.write_build_info(
                package_dir=pkg,
                git_sha="not-a-sha!",
                built_at="invalid-date",
            )
            self.assertEqual(info_default.git_sha, "")
            self.assertRegex(info_default.built_at, r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

            # Corrupt JSON, non-dict JSON, oversized file, control chars
            baked_path.write_text("{broken json", encoding="utf-8")
            self.assertEqual(mod.read_baked_build_info(pkg), {})

            baked_path.write_text('["not", "a", "dict"]', encoding="utf-8")
            self.assertEqual(mod.read_baked_build_info(pkg), {})

            baked_path.write_text("{" + '"a":"' + ("x" * 5000) + '"}', encoding="utf-8")
            self.assertEqual(mod.read_baked_build_info(pkg), {})

            baked_path.write_text(
                json.dumps(
                    {
                        "version": "1" * 32,
                        "git_sha": "23763b9",
                        "src_sha": info.src_sha,
                        "built_at": "2026-12-29T01:30:00Z",
                    }
                ),
                encoding="utf-8",
            )
            self.assertEqual(mod.read_baked_build_info(pkg)["version"], "1" * 32)

            baked_path.write_text(
                json.dumps(
                    {
                        "version": "1" * 33,
                        "git_sha": "23763b9",
                        "src_sha": info.src_sha,
                        "built_at": "2026-12-29T01:30:00Z",
                    }
                ),
                encoding="utf-8",
            )
            self.assertEqual(mod.read_baked_build_info(pkg)["version"], "")

            baked_path.write_text(
                json.dumps(
                    {
                        "version": "0.1.0\nbad",
                        "git_sha": "bad;cmd",
                        "src_sha": "short",
                        "built_at": "2026-99-99T00:00:00Z",
                    }
                ),
                encoding="utf-8",
            )
            sanitized = mod.read_baked_build_info(pkg)
            self.assertEqual(sanitized, {"version": "", "git_sha": "", "src_sha": "", "built_at": ""})

            # Missing file -> {}
            baked_path.unlink()
            self.assertEqual(mod.read_baked_build_info(pkg), {})

            # Symlink rejection for both read and write
            if _can_create_symlinks(root):
                target = root / "real_info.json"
                target.write_text(json.dumps(info.to_dict()), encoding="utf-8")
                baked_path.symlink_to(target)
                self.assertEqual(mod.read_baked_build_info(pkg), {})
                with self.assertRaises(OSError):
                    mod.write_build_info(package_dir=pkg)

    def test_detect_local_git_sha_and_get_build_info_precedence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # Non-git directory returns empty without invoking git
            non_git_pkg = root / "no_git" / "pkg"
            non_git_pkg.mkdir(parents=True)
            with mock.patch("bitcoin_review_bot.version.subprocess.run") as run_mock:
                self.assertEqual(mod._detect_local_git_sha(non_git_pkg), "")
            run_mock.assert_not_called()

            # Real git checkout: clean -> dirty outside pkg stays clean -> dirty inside pkg adds -dirty
            repo = root / "repo"
            pkg = repo / "src" / "bitcoin_review_bot"
            pkg.mkdir(parents=True)
            (pkg / "a.py").write_text("x = 1\n", encoding="utf-8")
            (repo / "README.md").write_text("# readme\n", encoding="utf-8")
            _git(repo, "init")
            _git(repo, "config", "user.email", "test@example.invalid")
            _git(repo, "config", "user.name", "Test")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "init")
            expected_short = _git(repo, "rev-parse", "--short=7", "HEAD").lower()

            self.assertEqual(mod._detect_local_git_sha(pkg), expected_short)

            # Edit unrelated file outside package dir -> still clean for package
            (repo / "README.md").write_text("# edited\n", encoding="utf-8")
            self.assertEqual(mod._detect_local_git_sha(pkg), expected_short)

            # Edit file inside package dir -> -dirty
            (pkg / "a.py").write_text("x = 2\n", encoding="utf-8")
            self.assertEqual(mod._detect_local_git_sha(pkg), f"{expected_short}-dirty")

            # get_build_info(): unbaked uses live src_sha + local git; baked uses baked git/built_at + live src_sha
            with mock.patch.object(mod, "_PACKAGE_DIR", pkg):
                mod.clear_build_info_cache()
                unbaked = mod.get_build_info()
                self.assertEqual(unbaked.version, __version__)
                self.assertEqual(unbaked.git_sha, f"{expected_short}-dirty")
                self.assertEqual(unbaked.src_sha, mod.compute_source_fingerprint(pkg))
                self.assertEqual(unbaked.built_at, "")

                mod.write_build_info(package_dir=pkg, git_sha="1234567", built_at="2026-12-29T01:30:00Z")
                baked_info = mod.get_build_info()
                self.assertEqual(baked_info.git_sha, "1234567")
                self.assertEqual(baked_info.built_at, "2026-12-29T01:30:00Z")
                self.assertEqual(baked_info.src_sha, mod.compute_source_fingerprint(pkg))

                # Fallback to baked src_sha if live fingerprint raises OSError
                mod.clear_build_info_cache()
                with mock.patch.object(mod, "compute_source_fingerprint", side_effect=OSError("boom")):
                    fb = mod.get_build_info()
                self.assertEqual(fb.src_sha, baked_info.src_sha)
                self.assertEqual(fb.git_sha, "1234567")

    def test_format_build_info_and_banner_combinations(self) -> None:
        full = mod.BuildInfo(
            version="0.1.0",
            git_sha="23763b9",
            src_sha="a1b2c3d4e5f6",
            built_at="2026-12-29T01:30:00Z",
        )
        self.assertEqual(
            mod.format_build_info(full),
            "0.1.0 (git=23763b9, src=a1b2c3d4e5f6, built=2026-12-29T01:30:00Z)",
        )
        self.assertEqual(
            mod.format_version_banner("bitcoin-review-bot", full),
            "bitcoin-review-bot 0.1.0 (git=23763b9, src=a1b2c3d4e5f6, built=2026-12-29T01:30:00Z)",
        )

        no_git = mod.BuildInfo(version="0.1.0", src_sha="a1b2c3d4e5f6", built_at="2026-12-29T01:30:00Z")
        self.assertEqual(
            mod.format_build_info(no_git),
            "0.1.0 (src=a1b2c3d4e5f6, built=2026-12-29T01:30:00Z)",
        )

        local_git = mod.BuildInfo(version="0.1.0", git_sha="23763b9-dirty", src_sha="a1b2c3d4e5f6")
        self.assertEqual(
            mod.format_build_info(local_git),
            "0.1.0 (git=23763b9-dirty, src=a1b2c3d4e5f6)",
        )

        src_only = mod.BuildInfo(version="0.1.0", src_sha="a1b2c3d4e5f6")
        self.assertEqual(mod.format_build_info(src_only), "0.1.0 (src=a1b2c3d4e5f6)")

        bare = mod.BuildInfo(version="0.1.0")
        self.assertEqual(mod.format_build_info(bare), "0.1.0")
        self.assertEqual(mod.format_version_banner("bitcoin-review-bot", bare), "bitcoin-review-bot 0.1.0")

        # Live repo get_build_info smoke
        mod.clear_build_info_cache()
        live = mod.get_build_info()
        self.assertEqual(live.version, __version__)
        self.assertTrue(re.fullmatch(r"[0-9a-f]{12}", live.src_sha))

        # SingleLineVersionAction prints unwrapped text and falls back to parser.prog if empty
        import argparse
        import io

        p = argparse.ArgumentParser(prog="demo-prog")
        p.add_argument("-V", "--version", action=mod.SingleLineVersionAction, version="x" * 120)
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            with self.assertRaises(SystemExit) as cm:
                p.parse_args(["--version"])
        self.assertEqual(cm.exception.code, 0)
        self.assertEqual(buf.getvalue(), ("x" * 120) + "\n")

        p2 = argparse.ArgumentParser(prog="demo-prog")
        p2.add_argument("--version", action=mod.SingleLineVersionAction, version="")
        buf2 = io.StringIO()
        with mock.patch("sys.stdout", buf2):
            with self.assertRaises(SystemExit) as cm2:
                p2.parse_args(["--version"])
        self.assertEqual(cm2.exception.code, 0)
        self.assertEqual(buf2.getvalue(), "demo-prog\n")

        # Lazy callable is not invoked until --version is actually parsed
        calls = 0

        def _lazy_banner() -> str:
            nonlocal calls
            calls += 1
            return "demo-prog 9.9.9 (src=0123456789ab)"

        p3 = argparse.ArgumentParser(prog="demo-prog")
        p3.add_argument("-V", "--version", action=mod.SingleLineVersionAction, version_factory=_lazy_banner)
        p3.parse_args([])
        self.assertEqual(calls, 0)
        buf3 = io.StringIO()
        with mock.patch("sys.stdout", buf3):
            with self.assertRaises(SystemExit) as cm3:
                p3.parse_args(["-V"])
        self.assertEqual(cm3.exception.code, 0)
        self.assertEqual(calls, 1)
        self.assertEqual(buf3.getvalue(), "demo-prog 9.9.9 (src=0123456789ab)\n")


if __name__ == "__main__":
    unittest.main()
