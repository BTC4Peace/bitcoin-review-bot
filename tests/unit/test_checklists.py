"""Unit tests for bitcoin_review_bot.checklists domain routing and layered Markdown loading."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from bitcoin_review_bot.checklists import (
    ALL_CHECKLIST_IDS,
    DOMAIN_CHECKLIST_IDS,
    FALLBACK_CHECKLIST_ID,
    MAX_CHECKLIST_FILE_BYTES,
    RECOGNIZED_CHECKLIST_FILENAMES,
    ChecklistLoadError,
    extract_static_analysis_paths,
    load_checklist_text,
    match_subsystem_checklists,
    render_subsystem_checklists,
    validate_checklists_dir,
)
from bitcoin_review_bot.models import DiffPayload


def _payload(
    changed_files: tuple[str, ...] = (),
    static_analysis: str = "",
) -> DiffPayload:
    return DiffPayload(
        base_sha="a" * 40,
        merge_sha="b" * 40,
        title="Test PR",
        body="",
        diff_stat="",
        diff="+int x = 1;\n",
        diff_mode="full",
        changed_files=changed_files,
        static_analysis=static_analysis,
    )


def _try_symlink(link_path: Path, target: Path, *, target_is_directory: bool = False) -> bool:
    try:
        os.symlink(str(target), str(link_path), target_is_directory=target_is_directory)
        return True
    except (OSError, NotImplementedError):
        return False


class ChecklistsTests(unittest.TestCase):
    def test_all_nine_domains_match_expected_paths_and_fallback_to_general(self) -> None:
        domain_samples: dict[str, tuple[str, ...]] = {
            "consensus_script": (
                "src/consensus/tx_verify.cpp",
                "src/script/interpreter.cpp",
                "src/validation.cpp",
                "src/primitives/transaction.h",
                "src/pow.cpp",
                "src/kernel/chainparams.cpp",
                "src/coins.cpp",
                "src/txdb.cpp",
                "src/uint256.h",
                "src/arith_uint256.cpp",
            ),
            "p2p_mempool": (
                "src/net_processing.cpp",
                "src/node/txdownloadman_impl.cpp",
                "src/node/peerman_args.cpp",
                "src/txmempool.cpp",
                "src/policy/rbf.cpp",
                "src/txgraph.cpp",
                "src/txorphanage.cpp",
                "src/addrman.cpp",
                "src/addrdb.cpp",
                "src/banman.cpp",
                "src/i2p.cpp",
                "src/torcontrol.cpp",
                "src/protocol.h",
                "src/headerssync.cpp",
                "src/blockencodings.cpp",
            ),
            "wallet_keys_db": (
                "src/wallet/spend.cpp",
                "src/key.cpp",
                "src/pubkey.cpp",
                "src/psbt.cpp",
                "src/outputtype.cpp",
                "src/addresstype.cpp",
                "src/signet.cpp",
                "src/script/descriptor.cpp",
            ),
            "crypto_secp256k1": (
                "src/crypto/sha256.cpp",
                "src/secp256k1/src/secp256k1.c",
                "src/bip324.cpp",
                "src/random.cpp",
                "src/support/cleanse.cpp",
                "src/support/allocators/secure.h",
                "src/support/lockedpool.cpp",
                "src/musig.cpp",
            ),
            "state_durability": (
                "src/dbwrapper.cpp",
                "src/flatfile.cpp",
                "src/undo.h",
                "src/node/blockstorage.cpp",
                "src/node/chainstate.cpp",
                "src/node/utxo_snapshot.cpp",
                "src/index/txindex.cpp",
                "src/wallet/walletdb.cpp",
                "src/wallet/sqlite.cpp",
            ),
            "concurrency_ipc": (
                "src/sync.h",
                "src/threadsafety.h",
                "src/scheduler.cpp",
                "src/util/thread.cpp",
                "src/ipc/capnp/init.cpp",
                "src/interfaces/node.h",
                "src/init.cpp",
                "src/httpserver.cpp",
                "src/validationinterface.cpp",
                "src/node/context.cpp",
            ),
            "public_contract_rpc": (
                "src/rpc/rawtransaction.cpp",
                "src/wallet/rpc/spend.cpp",
                "src/rest.cpp",
                "src/common/args.cpp",
                "src/bitcoin-cli.cpp",
                "src/bitcoind.cpp",
                "src/node/interface_ui.h",
                "src/zmq/zmqpublishnotifier.cpp",
                "doc/REST-interface.md",
                "doc/JSON-RPC-interface.md",
                "doc/release-notes/release-notes-28.0.md",
            ),
            "qt_gui_lifetimes": (
                "src/qt/walletview.cpp",
                "./src/qt/bitcoingui.cpp",
                r".\src\qt\sendcoinsdialog.cpp",
            ),
            "build_ci_guix": (
                "CMakeLists.txt",
                "src/CMakeLists.txt",
                "cmake/module/FindSQLite3.cmake",
                "depends/Makefile",
                "depends/packages/qt.mk",
                "ci/test/00_setup_env.sh",
                "contrib/guix/manifest.scm",
                "contrib/devtools/lint.py",
                "contrib/macdeploy/detached-sig-create.sh",
                "src/config/bitcoin-config.cmake.in",
            ),
        }
        self.assertEqual(set(domain_samples.keys()), set(DOMAIN_CHECKLIST_IDS))

        for expected_domain, paths in domain_samples.items():
            for sample_path in paths:
                with self.subTest(domain=expected_domain, path=sample_path):
                    matched = match_subsystem_checklists(_payload(changed_files=(sample_path,)))
                    self.assertIn(expected_domain, matched)
                    self.assertNotIn(FALLBACK_CHECKLIST_ID, matched)

        # Fallback to general when zero domain patterns match (including ignored traversal paths)
        self.assertEqual(
            match_subsystem_checklists(_payload(changed_files=("doc/README.md", "src/util/string.cpp"))),
            ("general",),
        )
        self.assertEqual(
            match_subsystem_checklists(_payload(changed_files=("src/../src/consensus/tx_verify.cpp",))),
            ("general",),
        )
        self.assertEqual(match_subsystem_checklists(_payload()), ("general",))

    def test_multi_domain_zero_cap_aggregation_and_static_analysis_caller_paths(self) -> None:
        # Touching files spanning all 9 domains returns all 9 in canonical order with zero cap
        all_files = (
            "src/consensus/tx_verify.cpp",
            "src/policy/rbf.cpp",
            "src/wallet/spend.cpp",
            "src/crypto/sha256.cpp",
            "src/flatfile.cpp",
            "src/sync.h",
            "src/rpc/mining.cpp",
            "src/qt/walletview.cpp",
            "CMakeLists.txt",
        )
        matched_all = match_subsystem_checklists(_payload(changed_files=all_files))
        self.assertEqual(matched_all, DOMAIN_CHECKLIST_IDS)

        # Unmatched utility change whose static_analysis mentions callers in consensus + rpc + depends
        static_md = (
            "### Callers of `ParseInt64`\n"
            "- `src/consensus/tx_verify.cpp:42` calls `ParseInt64`\n"
            "- `src/rpc/blockchain.cpp:118` calls `ParseInt64`\n"
            "- `depends/Makefile:10` and `src/../escape.cpp:1` (traversal ignored)\n"
        )
        extracted = extract_static_analysis_paths(static_md)
        self.assertIn("src/consensus/tx_verify.cpp", extracted)
        self.assertIn("src/rpc/blockchain.cpp", extracted)
        self.assertIn("depends/Makefile", extracted)
        self.assertFalse(any(".." in p for p in extracted))

        matched_via_static = match_subsystem_checklists(
            _payload(changed_files=("src/util/strencodings.cpp",), static_analysis=static_md)
        )
        self.assertEqual(
            matched_via_static,
            ("consensus_script", "public_contract_rpc", "build_ci_guix"),
        )

    def test_packaged_baselines_load_cleanly_and_reject_unknown_id(self) -> None:
        self.assertEqual(len(ALL_CHECKLIST_IDS), 10)
        self.assertEqual(len(RECOGNIZED_CHECKLIST_FILENAMES), 10)
        for cid in ALL_CHECKLIST_IDS:
            with self.subTest(checklist_id=cid):
                text = load_checklist_text(cid)
                self.assertTrue(text.strip())
                self.assertLessEqual(len(text.encode("utf-8")), MAX_CHECKLIST_FILE_BYTES)
                low = text.lower()
                for buzz in ("secret-less", "zero-secret", "zero-dependency", "stdlib-only", "pure-stdlib"):
                    self.assertNotIn(buzz, low)

        with self.assertRaises(ChecklistLoadError):
            load_checklist_text("nonexistent_domain")

    def test_private_checklists_dir_override_precedence_and_no_host_path_leak(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            private_dir = root / "secret_host_checklists_dir"
            private_dir.mkdir()
            (private_dir / "README.example.md").write_text("# ignored template\n", encoding="utf-8")
            (private_dir / "unrecognized_notes.md").write_text("# ignored custom\n", encoding="utf-8")
            (private_dir / "p2p_mempool.md").write_text(
                "# Private P2P Override\n- Check orphan churn cap.\n",
                encoding="utf-8",
            )

            recognized = validate_checklists_dir(private_dir)
            self.assertEqual(recognized, ("p2p_mempool",))

            # Override wins for p2p_mempool; packaged baseline still used for omitted consensus_script
            override_txt = load_checklist_text("p2p_mempool", checklists_dir=private_dir)
            self.assertIn("Private P2P Override", override_txt)
            baseline_txt = load_checklist_text("consensus_script", checklists_dir=private_dir)
            self.assertEqual(baseline_txt, load_checklist_text("consensus_script"))

            matched, rendered = render_subsystem_checklists(
                _payload(changed_files=("src/consensus/amount.h", "src/policy/rbf.cpp")),
                checklists_dir=private_dir,
            )
            self.assertEqual(matched, ("consensus_script", "p2p_mempool"))
            self.assertIn("Active subsystem checklists (2): `consensus_script`, `p2p_mempool`", rendered)
            self.assertIn("Private P2P Override", rendered)
            self.assertIn("## Checklist: `consensus_script`", rendered)
            # Host path must NEVER leak into rendered Markdown
            self.assertNotIn("secret_host_checklists_dir", rendered)
            self.assertNotIn(str(private_dir), rendered)

            # checklists_dir=None renders packaged baselines directly
            matched_base, rendered_base = render_subsystem_checklists(
                _payload(changed_files=("src/policy/rbf.cpp",)),
                checklists_dir=None,
            )
            self.assertEqual(matched_base, ("p2p_mempool",))
            self.assertNotIn("Private P2P Override", rendered_base)

            # Exact MAX_CHECKLIST_FILE_BYTES boundary is accepted
            exact_dir = root / "exact_limit"
            exact_dir.mkdir()
            (exact_dir / "general.md").write_bytes(b"a" * MAX_CHECKLIST_FILE_BYTES)
            self.assertEqual(validate_checklists_dir(exact_dir), ("general",))
            self.assertEqual(len(load_checklist_text("general", checklists_dir=exact_dir)), MAX_CHECKLIST_FILE_BYTES)

    def test_checklists_dir_fail_closed_validation_cases(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # 1. Missing directory
            with self.assertRaises(ChecklistLoadError):
                validate_checklists_dir(root / "does_not_exist")

            # 2. Regular file instead of directory
            not_a_dir = root / "not_a_dir.txt"
            not_a_dir.write_text("hi", encoding="utf-8")
            with self.assertRaises(ChecklistLoadError):
                validate_checklists_dir(not_a_dir)
            with self.assertRaises(ChecklistLoadError):
                load_checklist_text("general", checklists_dir=not_a_dir)

            # 3. Empty directory -> zero recognized <domain>.md files
            empty_dir = root / "empty"
            empty_dir.mkdir()
            with self.assertRaisesRegex(ChecklistLoadError, "zero recognized"):
                validate_checklists_dir(empty_dir)

            # 4. Directory with ONLY README.example.md and unrecognized .md -> zero recognized files
            readme_only = root / "readme_only"
            readme_only.mkdir()
            (readme_only / "README.example.md").write_text("# Example only\n", encoding="utf-8")
            (readme_only / "notes.md").write_text("# Not a domain ID\n", encoding="utf-8")
            with self.assertRaisesRegex(ChecklistLoadError, "zero recognized"):
                validate_checklists_dir(readme_only)
            with self.assertRaisesRegex(ChecklistLoadError, "zero recognized"):
                render_subsystem_checklists(_payload(changed_files=("src/net.cpp",)), checklists_dir=readme_only)

            # 5. Empty recognized checklist file (0 bytes)
            zero_byte_dir = root / "zero_byte"
            zero_byte_dir.mkdir()
            (zero_byte_dir / "general.md").write_bytes(b"")
            with self.assertRaisesRegex(ChecklistLoadError, "empty"):
                validate_checklists_dir(zero_byte_dir)

            # 6. Whitespace-only recognized checklist file
            ws_dir = root / "ws_only"
            ws_dir.mkdir()
            (ws_dir / "general.md").write_text("   \n\t\n", encoding="utf-8")
            with self.assertRaisesRegex(ChecklistLoadError, "whitespace"):
                validate_checklists_dir(ws_dir)

            # 7. Invalid UTF-8 recognized checklist file
            bad_utf8_dir = root / "bad_utf8"
            bad_utf8_dir.mkdir()
            (bad_utf8_dir / "general.md").write_bytes(b"\xff\xfe\x00\x80")
            with self.assertRaisesRegex(ChecklistLoadError, "UTF-8"):
                validate_checklists_dir(bad_utf8_dir)

            # 8. Oversized recognized checklist file (> 64_000 bytes)
            oversized_dir = root / "oversized"
            oversized_dir.mkdir()
            (oversized_dir / "general.md").write_text("x" * (MAX_CHECKLIST_FILE_BYTES + 1), encoding="utf-8")
            with self.assertRaisesRegex(ChecklistLoadError, "exceeds"):
                validate_checklists_dir(oversized_dir)

            # 9. Recognized filename that is a subdirectory rather than a regular file
            subdir_entry = root / "subdir_entry"
            subdir_entry.mkdir()
            (subdir_entry / "general.md").mkdir()
            with self.assertRaisesRegex(ChecklistLoadError, "regular file"):
                validate_checklists_dir(subdir_entry)

            # 10. Symlinked checklists_dir (mocked deterministically + real OS symlink when supported)
            good_dir = root / "good"
            good_dir.mkdir()
            (good_dir / "general.md").write_text("# Valid\n- Item\n", encoding="utf-8")

            with mock.patch("bitcoin_review_bot.checklists.loader.is_symlink_or_reparse", return_value=True):
                with self.assertRaisesRegex(ChecklistLoadError, "symlink"):
                    validate_checklists_dir(good_dir)
                with self.assertRaisesRegex(ChecklistLoadError, "symlink"):
                    load_checklist_text("general", checklists_dir=good_dir)

            link_dir = root / "link_dir"
            if _try_symlink(link_dir, good_dir, target_is_directory=True):
                with self.assertRaisesRegex(ChecklistLoadError, "symlink"):
                    validate_checklists_dir(link_dir)

            # 11. Symlinked / broken-symlink <domain>.md file inside checklists_dir
            file_link_dir = root / "file_link_dir"
            file_link_dir.mkdir()
            outside = root / "outside.md"
            outside.write_text("# Outside secret\n", encoding="utf-8")

            # Mocked symlink detection on candidate file only (dir returns False, file returns True)
            with mock.patch(
                "bitcoin_review_bot.checklists.loader.is_symlink_or_reparse",
                side_effect=lambda p: Path(p).name == "general.md",
            ):
                with self.assertRaisesRegex(ChecklistLoadError, "symlink"):
                    load_checklist_text("general", checklists_dir=good_dir)
                with self.assertRaisesRegex(ChecklistLoadError, "symlink"):
                    validate_checklists_dir(good_dir)

            # Real OS symlink and broken symlink when supported by platform permissions
            if _try_symlink(file_link_dir / "general.md", outside, target_is_directory=False):
                with self.assertRaisesRegex(ChecklistLoadError, "symlink"):
                    validate_checklists_dir(file_link_dir)
                with self.assertRaisesRegex(ChecklistLoadError, "symlink"):
                    load_checklist_text("general", checklists_dir=file_link_dir)

            broken_dir = root / "broken_link_dir"
            broken_dir.mkdir()
            (broken_dir / "p2p_mempool.md").write_text("# Valid\n- Item\n", encoding="utf-8")
            if _try_symlink(broken_dir / "general.md", root / "missing_target.md", target_is_directory=False):
                with self.assertRaisesRegex(ChecklistLoadError, "symlink"):
                    validate_checklists_dir(broken_dir)
                with self.assertRaisesRegex(ChecklistLoadError, "symlink"):
                    load_checklist_text("general", checklists_dir=broken_dir)

            # 12. PermissionError on dir/file raises ChecklistLoadError (never uncaught PermissionError)
            # and NEVER leaks the host directory name/path in the error message
            secret_perm_dir = root / "secret_perm_host_dir"
            secret_perm_dir.mkdir()
            (secret_perm_dir / "general.md").write_text("# Valid\n", encoding="utf-8")

            with mock.patch.object(
                Path,
                "iterdir",
                side_effect=PermissionError(13, "Permission denied", str(secret_perm_dir)),
            ):
                with self.assertRaises(ChecklistLoadError) as ctx_v:
                    validate_checklists_dir(secret_perm_dir)
                self.assertNotIn("secret_perm_host_dir", str(ctx_v.exception))
                self.assertIn("Permission denied", str(ctx_v.exception))

                with self.assertRaises(ChecklistLoadError) as ctx_l:
                    load_checklist_text("general", checklists_dir=secret_perm_dir)
                self.assertNotIn("secret_perm_host_dir", str(ctx_l.exception))
                self.assertIn("Permission denied", str(ctx_l.exception))

            orig_lstat = Path.lstat

            def _deny_file_lstat(self: Path, *args: object, **kwargs: object) -> os.stat_result:
                if self.name == "general.md":
                    raise PermissionError(13, "Permission denied", str(self))
                return orig_lstat(self, *args, **kwargs)  # type: ignore[arg-type]

            with mock.patch.object(Path, "lstat", _deny_file_lstat):
                with self.assertRaises(ChecklistLoadError) as ctx_fl:
                    load_checklist_text("general", checklists_dir=secret_perm_dir)
                self.assertNotIn("secret_perm_host_dir", str(ctx_fl.exception))
                self.assertIn("general.md", str(ctx_fl.exception))

            # 13. Case-mismatched filename (e.g. GENERAL.md on Windows/macOS) is NOT loaded as general.md
            case_dir = root / "case_dir"
            case_dir.mkdir()
            (case_dir / "p2p_mempool.md").write_text("# Private P2P\n", encoding="utf-8")
            (case_dir / "GENERAL.md").write_text("# Wrong Case Unvalidated\n", encoding="utf-8")
            self.assertEqual(validate_checklists_dir(case_dir), ("p2p_mempool",))
            loaded_gen = load_checklist_text("general", checklists_dir=case_dir)
            self.assertNotIn("Wrong Case Unvalidated", loaded_gen)
            self.assertEqual(loaded_gen, load_checklist_text("general"))

    def test_extract_static_analysis_paths_ignores_build_flag_blast_radius_subsection(self) -> None:
        sa = (
            "Summary: analysis_complete=true; has_prod_cpp_changes=false\n\n"
            "### Uncompiled #ifdef Guards\n"
            "- `src/test/fuzz/fuzz.cpp:43-45` [diff_inside] (`#ifdef __AFL_FUZZ_INIT`)\n\n"
            "### Build-Flag Blast Radius\n"
            "- CMake files: `CMakeLists.txt`\n"
            "- Added flags: `-Wextra-semi`\n"
            "- Uncompiled guard footprint in `src/`: `windows` (42 files; e.g. `src/validation.cpp`, `src/wallet/spend.cpp`, `src/qt/notificator.cpp`)\n"
            "- Flag-targeted heuristic leads (verify via `read_file`):\n"
            "  - `src/net_processing.cpp:99` (`-Wextra-semi`): `TRACEPOINT_SEMAPHORE(net, ev);`\n\n"
            "### Changed Functions\n"
            "- `src/util/check.cpp:10-20` `CheckFunc`\n"
        )
        paths = extract_static_analysis_paths(sa)
        # Mode A (changed-file guards) and Changed Functions ARE preserved
        self.assertIn("src/test/fuzz/fuzz.cpp", paths)
        self.assertIn("src/util/check.cpp", paths)
        # Untouched blast-radius files are excluded so Audit C doesn't activate unrelated checklists
        for excluded in (
            "src/validation.cpp",
            "src/wallet/spend.cpp",
            "src/qt/notificator.cpp",
            "src/net_processing.cpp",
        ):
            self.assertNotIn(excluded, paths)

        # CMake-only PR still routes strictly to build_ci_guix, not consensus/wallet/qt/p2p
        cmake_only = _payload(
            changed_files=("CMakeLists.txt",),
            static_analysis=(
                "Summary: analysis_complete=true; has_prod_cpp_changes=false\n\n"
                "### Build-Flag Blast Radius\n"
                "- Uncompiled guard footprint in `src/`: `windows` (`src/validation.cpp`, `src/wallet/spend.cpp`, `src/qt/notificator.cpp`)\n"
            ),
        )
        self.assertEqual(match_subsystem_checklists(cmake_only), ("build_ci_guix",))


if __name__ == "__main__":
    unittest.main()
