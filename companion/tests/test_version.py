"""Unit tests for bitcoin_audit_worker.version."""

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

from bitcoin_audit_worker import __version__
from bitcoin_audit_worker import version as mod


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


class WorkerVersionModuleTests(unittest.TestCase):
    def tearDown(self) -> None:
        mod.clear_build_info_cache()

    def test_sanitizers_accept_valid_and_reject_malformed_inputs(self) -> None:
        self.assertEqual(mod._sanitize_git_sha("  ABCDEF1  "), "abcdef1")
        self.assertEqual(mod._sanitize_git_sha("23763B9-dirty"), "23763b9-dirty")
        for bad_sha in ("", "123456", "a" * 41, "zzzzzzz", "23763b9-DIRTY", "23763b9;id", None, 42):
            self.assertEqual(mod._sanitize_git_sha(bad_sha), "", msg=f"bad_sha={bad_sha!r}")

        self.assertEqual(mod._sanitize_src_sha("9F8E7D6C5B4A"), "9f8e7d6c5b4a")
        for bad_src in ("", "9f8e7d6c5b4", "9f8e7d6c5b4a0", "z98e7d6c5b4a", None, 42):
            self.assertEqual(mod._sanitize_src_sha(bad_src), "", msg=f"bad_src={bad_src!r}")

        self.assertEqual(mod._sanitize_built_at("2026-12-29T01:30:00Z"), "2026-12-29T01:30:00Z")
        for bad_ts in ("", "2026-12-29T01:30:00+00:00", "2026-02-30T00:00:00Z", "bad", None, 123):
            self.assertEqual(mod._sanitize_built_at(bad_ts), "", msg=f"bad_ts={bad_ts!r}")

    def test_compute_source_fingerprint_deterministic_crlf_lf_and_exclusions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pkg_lf = root / "pkg_lf"
            pkg_crlf = root / "pkg_crlf"
            for pkg, nl in ((pkg_lf, b"\n"), (pkg_crlf, b"\r\n")):
                (pkg / "sub").mkdir(parents=True)
                (pkg / "__init__.py").write_bytes(b"__version__ = '0.3.0'" + nl)
                (pkg / "sub" / "worker.py").write_bytes(b"def run():" + nl + b"    return 1" + nl)
                (pkg / "sub" / "notes.md").write_bytes(b"# Notes" + nl + b"Line" + nl)

            fp_lf = mod.compute_source_fingerprint(pkg_lf)
            fp_crlf = mod.compute_source_fingerprint(pkg_crlf)
            self.assertRegex(fp_lf, r"^[0-9a-f]{12}$")
            self.assertEqual(fp_lf, fp_crlf)

            (pkg_lf / "__pycache__").mkdir()
            (pkg_lf / "__pycache__" / "worker.py").write_text("x = 1\n", encoding="utf-8")
            (pkg_lf / "worker.egg-info").mkdir()
            (pkg_lf / "worker.egg-info" / "info.md").write_text("# ignored\n", encoding="utf-8")
            (pkg_lf / "_build_info.json").write_text('{"src_sha":"000000000000"}\n', encoding="utf-8")
            self.assertEqual(mod.compute_source_fingerprint(pkg_lf), fp_lf)

            if _can_create_symlinks(root):
                outside = root / "outside.py"
                outside.write_text("X = 1\n", encoding="utf-8")
                (pkg_lf / "linked.py").symlink_to(outside)
                self.assertEqual(mod.compute_source_fingerprint(pkg_lf), fp_lf)

            (pkg_lf / "sub" / "worker.py").write_text("def run():\n    return 2\n", encoding="utf-8")
            self.assertNotEqual(mod.compute_source_fingerprint(pkg_lf), fp_lf)

            self.assertEqual(mod.compute_source_fingerprint(root / "missing"), "")
            empty = root / "empty"
            empty.mkdir()
            self.assertEqual(mod.compute_source_fingerprint(empty), "")

    def test_write_read_baked_and_get_build_info(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            pkg = repo / "companion" / "bitcoin_audit_worker"
            pkg.mkdir(parents=True)
            (pkg / "server.py").write_text("PORT = 8787\n", encoding="utf-8")
            _git(repo, "init")
            _git(repo, "config", "user.email", "test@example.invalid")
            _git(repo, "config", "user.name", "Test")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "init")
            expected_short = _git(repo, "rev-parse", "--short=7", "HEAD").lower()

            with mock.patch.object(mod, "_PACKAGE_DIR", pkg):
                mod.clear_build_info_cache()
                unbaked = mod.get_build_info()
                self.assertEqual(unbaked.version, __version__)
                self.assertEqual(unbaked.git_sha, expected_short)
                self.assertEqual(unbaked.built_at, "")
                self.assertRegex(unbaked.src_sha, r"^[0-9a-f]{12}$")

                # Dirty package adds -dirty suffix
                (pkg / "server.py").write_text("PORT = 8788\n", encoding="utf-8")
                self.assertEqual(mod._detect_local_git_sha(pkg), f"{expected_short}-dirty")

                # Default package_dir=None writes into _PACKAGE_DIR
                written = mod.write_build_info(
                    git_sha="23763B9",
                    built_at="2026-12-29T01:30:00Z",
                )
                self.assertEqual(written.git_sha, "23763b9")
                self.assertEqual(written.built_at, "2026-12-29T01:30:00Z")
                baked_path = pkg / "_build_info.json"
                if os.name == "posix":
                    self.assertEqual(stat.S_IMODE(baked_path.stat().st_mode), 0o644)

                baked_dict = mod.read_baked_build_info(pkg)
                self.assertEqual(baked_dict["version"], __version__)

                baked = mod.get_build_info()
                self.assertEqual(baked.git_sha, "23763b9")
                self.assertEqual(baked.built_at, "2026-12-29T01:30:00Z")
                self.assertEqual(baked.src_sha, written.src_sha)

                # Fallback to baked src_sha on OSError
                mod.clear_build_info_cache()
                with mock.patch.object(mod, "compute_source_fingerprint", side_effect=OSError("io")):
                    fb = mod.get_build_info()
                self.assertEqual(fb.src_sha, written.src_sha)

                # Version length & control-char sanitization
                baked_path.write_text(json.dumps({"version": "v" * 32}), encoding="utf-8")
                self.assertEqual(mod.read_baked_build_info(pkg)["version"], "v" * 32)
                baked_path.write_text(json.dumps({"version": "v" * 33}), encoding="utf-8")
                self.assertEqual(mod.read_baked_build_info(pkg)["version"], "")
                baked_path.write_text(json.dumps({"version": "0.3.0\x7f"}), encoding="utf-8")
                self.assertEqual(mod.read_baked_build_info(pkg)["version"], "")
                baked_path.write_text(json.dumps({"version": 123}), encoding="utf-8")
                self.assertEqual(mod.read_baked_build_info(pkg)["version"], "")

                # Oversized / invalid JSON / symlink rejected
                baked_path.write_text("{" + '"x":"' + ("a" * 5000) + '"}', encoding="utf-8")
                self.assertEqual(mod.read_baked_build_info(pkg), {})
                baked_path.write_text("not json", encoding="utf-8")
                self.assertEqual(mod.read_baked_build_info(pkg), {})
                if _can_create_symlinks(root):
                    baked_path.unlink()
                    target = root / "target.json"
                    target.write_text(json.dumps(written.to_dict()), encoding="utf-8")
                    baked_path.symlink_to(target)
                    self.assertEqual(mod.read_baked_build_info(pkg), {})
                    with self.assertRaises(OSError):
                        mod.write_build_info(package_dir=pkg)

    def test_format_build_info_and_banner(self) -> None:
        info = mod.BuildInfo(
            version="0.3.0",
            git_sha="23763b9",
            src_sha="9f8e7d6c5b4a",
            built_at="2026-12-29T01:30:00Z",
        )
        self.assertEqual(
            mod.format_build_info(info),
            "0.3.0 (git=23763b9, src=9f8e7d6c5b4a, built=2026-12-29T01:30:00Z)",
        )
        self.assertEqual(
            mod.format_version_banner("bitcoin-audit-worker", info),
            "bitcoin-audit-worker 0.3.0 (git=23763b9, src=9f8e7d6c5b4a, built=2026-12-29T01:30:00Z)",
        )
        self.assertEqual(
            mod.format_build_info(mod.BuildInfo(version="0.3.0", src_sha="9f8e7d6c5b4a")),
            "0.3.0 (src=9f8e7d6c5b4a)",
        )
        self.assertEqual(mod.format_build_info(mod.BuildInfo(version="0.3.0")), "0.3.0")

        mod.clear_build_info_cache()
        live = mod.get_build_info()
        self.assertEqual(live.version, __version__)
        self.assertTrue(re.fullmatch(r"[0-9a-f]{12}", live.src_sha))

        import argparse
        import io

        p = argparse.ArgumentParser(prog="worker-prog")
        p.add_argument("-V", "--version", action=mod.SingleLineVersionAction, version="y" * 120)
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            with self.assertRaises(SystemExit) as cm:
                p.parse_args(["-V"])
        self.assertEqual(cm.exception.code, 0)
        self.assertEqual(buf.getvalue(), ("y" * 120) + "\n")

        p2 = argparse.ArgumentParser(prog="worker-prog")
        p2.add_argument("--version", action=mod.SingleLineVersionAction, version="")
        buf2 = io.StringIO()
        with mock.patch("sys.stdout", buf2):
            with self.assertRaises(SystemExit) as cm2:
                p2.parse_args(["--version"])
        self.assertEqual(cm2.exception.code, 0)
        self.assertEqual(buf2.getvalue(), "worker-prog\n")

        # Lazy callable is not invoked until --version is actually parsed
        calls = 0

        def _lazy_banner() -> str:
            nonlocal calls
            calls += 1
            return "worker-prog 9.9.9 (src=abcdef012345)"

        p3 = argparse.ArgumentParser(prog="worker-prog")
        p3.add_argument("-V", "--version", action=mod.SingleLineVersionAction, version_factory=_lazy_banner)
        p3.parse_args([])
        self.assertEqual(calls, 0)
        buf3 = io.StringIO()
        with mock.patch("sys.stdout", buf3):
            with self.assertRaises(SystemExit) as cm3:
                p3.parse_args(["--version"])
        self.assertEqual(cm3.exception.code, 0)
        self.assertEqual(calls, 1)
        self.assertEqual(buf3.getvalue(), "worker-prog 9.9.9 (src=abcdef012345)\n")


if __name__ == "__main__":
    unittest.main()
