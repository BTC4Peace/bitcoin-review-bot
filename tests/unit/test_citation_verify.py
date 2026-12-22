"""Unit tests for bitcoin_review_bot.citation_verify."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from bitcoin_review_bot.citation_verify import (
    format_citation_issues_compact,
    format_citation_mismatches_for_repair,
    verify_review_citations,
)
from bitcoin_review_bot.git_ops import run_git


def _init_repo(repo: Path, files: dict[str, str], msg: str = "init") -> str:
    repo.mkdir(parents=True, exist_ok=True)
    run_git(["init"], cwd=repo)
    run_git(["config", "user.name", "Test"], cwd=repo)
    run_git(["config", "user.email", "test@example.com"], cwd=repo)
    for rel, content in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    run_git(["add", "."], cwd=repo)
    run_git(["commit", "-m", msg], cwd=repo)
    return run_git(["rev-parse", "HEAD"], cwd=repo).stdout.strip()


def _commit_files(repo: Path, files: dict[str, str], msg: str) -> str:
    for rel, content in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    run_git(["add", "."], cwd=repo)
    run_git(["commit", "-m", msg], cwd=repo)
    return run_git(["rev-parse", "HEAD"], cwd=repo).stdout.strip()


class CitationVerifyTests(unittest.TestCase):
    def test_catches_pr115_drift_patterns_including_inside_details(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            init_lines = ["// pad\n"] * 793
            init_lines.append("void InitParameterInteraction(ArgsManager& args) {\n")  # 794
            init_lines.extend(["    // -whitebind/-connect block\n"] * 36)  # 795..830
            init_lines.append("    if (!args.GetBoolArg(\"-listen\", true)) {\n")  # 831
            init_lines.extend(["        // setup\n"] * 6)  # 832..837
            init_lines.append("        args.SoftSetBoolArg(\"-listenonion\", false);\n")  # 838
            init_lines.extend(["    }\n"] * 6)  # 839..844

            ctx_lines = ["// header\n"] * 92
            ctx_lines.append("    std::unique_ptr<CBlockPolicyEstimator> fee_estimator_man;\n")  # 93
            ctx_lines.append("    std::unique_ptr<NetGroupManager> netgroupman;\n")  # 94
            ctx_lines.append("    std::unique_ptr<TorController> tor_controller;\n")  # 95

            net_lines = ["// net\n"] * 625
            net_lines.append("bool ConnectToSocket(int sock) {\n")  # 626
            net_lines.extend(["    // body\n"] * 4)  # 627..630
            net_lines.append("    LogConnectFailure(\n")  # 631
            net_lines.append("        \"connect failed\",\n")  # 632
            net_lines.append("        sock);\n")  # 633
            net_lines.append("    return false;\n")  # 634
            net_lines.append("    return false;\n")  # 635

            log_lines = ["// logging\n"] * 223
            log_lines.append("const auto& CategoryLevels() const\n")  # 224
            log_lines.append("{\n")  # 225
            log_lines.append("    return m_levels;\n")  # 226
            log_lines.append("}\n")  # 227

            head_sha = _init_repo(
                repo,
                {
                    "src/init.cpp": "".join(init_lines),
                    "src/node/context.h": "".join(ctx_lines),
                    "src/netbase.cpp": "".join(net_lines),
                    "src/logging.h": "".join(log_lines),
                },
            )

            review = (
                "> **Risk:** Low | **Triage:** `routine`\n"
                "> **Findings:** No blocking issues found.\n\n"
                "## Summary\n"
                "- Checks `tor_controller` at `src/node/context.h:93`.\n"
                "- `LogConnectFailure` in `ConnectToSocket` (`src/netbase.cpp:635`).\n"
                "- `CategoryLevels()` (`src/logging.h:225-227`) returns levels.\n\n"
                "<details>\n"
                "<summary>Cross-Review Reconciliation</summary>\n\n"
                "- Verified `SoftSetBoolArg(\"-listenonion\", false)` inside `InitParameterInteraction` "
                "at `src/init.cpp:801-813` and `src/init.cpp:809`.\n"
                "</details>\n\n"
                "Triage: routine\n"
            )

            issues = verify_review_citations(review, repo_root=repo, head_sha=head_sha)
            by_raw = {issue.raw_citation: issue for issue in issues}

            self.assertIn("src/node/context.h:93", by_raw)
            self.assertEqual(by_raw["src/node/context.h:93"].kind, "symbol_mismatch")
            self.assertIn(95, by_raw["src/node/context.h:93"].suggested_lines)

            self.assertIn("src/netbase.cpp:635", by_raw)
            self.assertEqual(by_raw["src/netbase.cpp:635"].kind, "symbol_mismatch")
            self.assertIn(631, by_raw["src/netbase.cpp:635"].suggested_lines)

            self.assertIn("src/logging.h:225-227", by_raw)
            self.assertEqual(by_raw["src/logging.h:225-227"].kind, "symbol_mismatch")
            self.assertIn(224, by_raw["src/logging.h:225-227"].suggested_lines)

            self.assertIn("src/init.cpp:801-813", by_raw)
            self.assertIn("src/init.cpp:809", by_raw)
            self.assertIn(838, by_raw["src/init.cpp:809"].suggested_lines)

            report = format_citation_mismatches_for_repair(issues)
            self.assertIn("src/init.cpp:809", report)
            self.assertIn("838:", report)
            self.assertIn("tor_controller", report)

            # Once fixed to exact lines, verifier reports zero issues
            fixed_review = (
                "> **Risk:** Low | **Triage:** `routine`\n"
                "> **Findings:** No blocking issues found.\n\n"
                "## Summary\n"
                "- Checks `tor_controller` at `src/node/context.h:95`.\n"
                "- `LogConnectFailure` in `ConnectToSocket` (`src/netbase.cpp:631-633`).\n"
                "- `CategoryLevels()` (`src/logging.h:224-227`) returns levels.\n\n"
                "<details>\n"
                "<summary>Cross-Review Reconciliation</summary>\n\n"
                "- Verified `SoftSetBoolArg(\"-listenonion\", false)` inside `InitParameterInteraction` "
                "at `src/init.cpp:831-843` and `src/init.cpp:838`.\n"
                "</details>\n\n"
                "Triage: routine\n"
            )
            self.assertEqual(verify_review_citations(fixed_review, repo_root=repo, head_sha=head_sha), [])

    def test_hard_errors_bounds_missing_traversal_and_deleted_file_exemption(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            head_sha = _init_repo(
                repo,
                {
                    "src/val.cpp": "int CheckBlock() {\n    return 1;\n}\n",
                    "CMakeLists.txt": "cmake_minimum_required(VERSION 3.22)\n",
                },
            )
            diff_with_delete = (
                "diff --git a/src/removed.cpp b/src/removed.cpp\n"
                "deleted file mode 100644\n"
                "--- a/src/removed.cpp\n"
                "+++ /dev/null\n"
                "@@ -1,2 +0,0 @@\n"
                "-void OldRemovedFunc() {}\n"
            )
            review = (
                "- Out of bounds `src/val.cpp:99`.\n"
                "- Partial out-of-bounds range `src/val.cpp:2-99`.\n"
                "- Invalid reversed range `src/val.cpp:3-1`.\n"
                "- Zero line `src/val.cpp:0`.\n"
                "- Missing file `src/does_not_exist.cpp:5`.\n"
                "- Deleted in PR `src/removed.cpp:1` (`OldRemovedFunc`).\n"
                "- Traversal `src/../outside.txt:1`.\n"
                "- Valid root `CMakeLists.txt:1`.\n"
            )
            issues = verify_review_citations(
                review,
                repo_root=repo,
                head_sha=head_sha[:12],
                diff_text=diff_with_delete,
            )
            kinds_by_raw = {i.raw_citation: i.kind for i in issues}
            self.assertEqual(kinds_by_raw.get("src/val.cpp:99"), "out_of_bounds")
            self.assertEqual(kinds_by_raw.get("src/val.cpp:2-99"), "out_of_bounds")
            self.assertEqual(kinds_by_raw.get("src/val.cpp:3-1"), "invalid_range")
            self.assertEqual(kinds_by_raw.get("src/val.cpp:0"), "invalid_range")
            self.assertEqual(kinds_by_raw.get("src/does_not_exist.cpp:5"), "missing_file")
            self.assertEqual(kinds_by_raw.get("src/../outside.txt:1"), "path_traversal")
            # Deleted file in diff and valid root CMakeLists.txt must NOT be flagged
            self.assertNotIn("src/removed.cpp:1", kinds_by_raw)
            self.assertNotIn("CMakeLists.txt:1", kinds_by_raw)

    def test_false_positive_protections(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            head_sha = _init_repo(
                repo,
                {
                    "src/app.cpp": (
                        "bool AppInitMain() {\n"  # 1
                        "    int a = 1;\n"  # 2
                        "    int b = 2;\n"  # 3
                        "    return a + b > 0;\n"  # 4
                        "}\n"  # 5
                        "void OtherCaller() {\n"  # 6
                        "    LegacyHelper();\n"  # 7
                        "}\n"  # 8
                    ),
                    "src/test/tor_tests.cpp": (
                        "BOOST_AUTO_TEST_CASE(connect_failure_logging)\n"  # 1
                        "{\n"  # 2
                        "    TorController ctrl;\n"  # 3
                        "}\n"  # 4
                    ),
                    "src/a.cpp": "void HelperAlpha() {}\n",
                    "src/b.cpp": "void HelperBeta() {}\n",
                },
            )
            diff_text = (
                "diff --git a/src/app.cpp b/src/app.cpp\n"
                "--- a/src/app.cpp\n"
                "+++ b/src/app.cpp\n"
                "@@ -2,4 +2,3 @@ bool AppInitMain() {\n"
                "     int a = 1;\n"
                "-    LegacyHelper();\n"
                "     int b = 2;\n"
                "     return a + b > 0;\n"
            )
            review = (
                # 1. Enclosing function name above body line
                "- Inside `AppInitMain` (`src/app.cpp:4`), return value is positive.\n"
                # 2. Test case header citing symbol used inside its body
                "- `src/test/tor_tests.cpp:1` tests `TorController` behavior.\n"
                # 3. Removed symbol in diff hunk (even though it still exists at line 7)
                "- Removed `LegacyHelper` at `src/app.cpp:3`.\n"
                # 4. Cross-file citations on same line do not mix anchors
                "- `HelperAlpha` (`src/a.cpp:1`) calls `HelperBeta` (`src/b.cpp:1`).\n"
                # 5. Refuted wrong line (before-only cue) paired with accurate line
                "- Audit B mis-cited `src/app.cpp:2` for `LegacyHelper` (see `src/app.cpp:7`).\n"
                # 6. Generic lowercase token is not treated as a distinctive symbol anchor
                "- Checks `return` value at `src/app.cpp:2`.\n"
                # 7. URLs, fenced blocks, HTML comments, and stats block are ignored
                "https://github.com/bitcoin/bitcoin/blob/master/src/app.cpp#L9999\n"
                "- Upstream link https://github.com/bitcoin/bitcoin/blob/master/src/app.cpp#L9998\n"
                "<!-- src/missing.cpp:999 -->\n"
                "```cpp\n"
                "// src/missing_in_fence.cpp:123\n"
                "```\n"
                "<details>\n"
                "<summary>📊 Token Usage & Review Stats</summary>\n"
                "src/missing_in_stats.cpp:10\n"
                "</details>\n"
            )
            issues = verify_review_citations(review, repo_root=repo, head_sha=head_sha, diff_text=diff_text)
            self.assertEqual(issues, [])

            # Citations AFTER </details> of the stats block are still verified
            after_stats = (
                "<details>\n"
                "<summary>📊 Token Usage & Review Stats</summary>\n"
                "src/ignored_in_stats.cpp:10\n"
                "</details>\n"
                "- Real bad citation `src/after_stats_missing.cpp:1`.\n"
            )
            after_issues = verify_review_citations(after_stats, repo_root=repo, head_sha=head_sha)
            self.assertEqual([i.raw_citation for i in after_issues], ["src/after_stats_missing.cpp:1"])

            # Refutation guard MUST still catch when the Judge's own "actually" line is ALSO wrong!
            bad_correction = (
                "- Audit B mis-cited `src/app.cpp:2`; `LegacyHelper` is actually at `src/app.cpp:4`.\n"
            )
            bad_issues = verify_review_citations(bad_correction, repo_root=repo, head_sha=head_sha)
            self.assertEqual([i.raw_citation for i in bad_issues], ["src/app.cpp:4"])

            # PR #116 pattern: "corrected `Symbol` from `file:A` to `file:B`" or "`file:A` -> `file:B`"
            # must NOT let the refutation cue bleed into `file:B`, and must inherit `Symbol` for `file:B`.
            key_lines = ["// header\n"] * 234 + ["\n", "void GenerateRandomKey();\n"]
            key_sha = _commit_files(repo, {"src/key.h": "".join(key_lines)}, "Add key.h")
            bad_adjust_from_to = (
                "- Corrected `GenerateRandomKey` from `src/key.h:236` to `src/key.h:235`.\n"
            )
            issues_from_to = verify_review_citations(bad_adjust_from_to, repo_root=repo, head_sha=key_sha)
            self.assertEqual([i.raw_citation for i in issues_from_to], ["src/key.h:235"])
            self.assertEqual(issues_from_to[0].suggested_lines, (236,))

            bad_adjust_arrow = (
                "- Adjusted `GenerateRandomKey` (`src/key.h:236` -> `src/key.h:235`).\n"
            )
            issues_arrow = verify_review_citations(bad_adjust_arrow, repo_root=repo, head_sha=key_sha)
            self.assertEqual([i.raw_citation for i in issues_arrow], ["src/key.h:235"])
            self.assertEqual(issues_arrow[0].suggested_lines, (236,))

            good_adjust = (
                "- Corrected `GenerateRandomKey` from `src/key.h:235` to `src/key.h:236`.\n"
            )
            self.assertEqual(verify_review_citations(good_adjust, repo_root=repo, head_sha=key_sha), [])

    def test_git_show_mode_reads_target_commit_when_head_differs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            sha1 = _init_repo(
                repo,
                {"src/target.cpp": "void TargetSymbol() {}\n"},
                "c1",
            )
            _commit_files(
                repo,
                {"src/target.cpp": "// line 1\n// line 2\n// line 3\nvoid TargetSymbol() {}\n"},
                "c2",
            )
            # HEAD is now c2 (line 4), while target head_sha is sha1 (line 1)
            review_sha1_ok = "- Calls `TargetSymbol` at `src/target.cpp:1`.\n"
            self.assertEqual(verify_review_citations(review_sha1_ok, repo_root=repo, head_sha=sha1), [])

            review_sha1_bad = "- Calls `TargetSymbol` at `src/target.cpp:4`.\n"
            issues = verify_review_citations(review_sha1_bad, repo_root=repo, head_sha=sha1)
            self.assertEqual(len(issues), 1)
            self.assertEqual(issues[0].kind, "out_of_bounds")

    def test_format_citation_mismatches_caps_max_issues(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            head_sha = _init_repo(repo, {"src/a.cpp": "int x = 1;\n"})
            review = "\n".join(f"- Missing `src/missing_{i}.cpp:1`." for i in range(5))
            issues = verify_review_citations(review, repo_root=repo, head_sha=head_sha)
            self.assertEqual(len(issues), 5)
            report = format_citation_mismatches_for_repair(issues, max_issues=2)
            self.assertIn("1. [missing_file]", report)
            self.assertIn("2. [missing_file]", report)
            self.assertIn("+3 more citation mismatch(es) omitted", report)

            exact_report = format_citation_mismatches_for_repair(issues, max_issues=5)
            self.assertIn("5. [missing_file]", exact_report)
            self.assertNotIn("omitted", exact_report)

    def test_adjacent_backtick_citations_multirange_and_proposed_fix_no_false_positives(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            rawtx_lines = ["// pad"] * 190
            rawtx_lines[59] = "        if (rbf.value_or(true)) {"
            rawtx_lines[60] = "            nSequence = MAX_BIP125_RBF_SEQUENCE;"
            rawtx_lines[161] = "CMutableTransaction ConstructTransaction(const UniValue& inputs_in) {"
            rawtx_lines[180] = "    if (rbf.has_value() && rbf.value() && !SignalsOptInRBF(tx)) {"
            rawtx_lines[181] = '        throw JSONRPCError(RPC_INVALID_PARAMETER, "Sequence number(s) contradict replaceable option");'

            spend_lines = ["// pad"] * 1600
            spend_lines[1555] = "    CTxIn input(outpoint, rbf ? MAX_BIP125_RBF_SEQUENCE : MAX_SEQUENCE_NONFINAL);"

            rbf_test_lines = ["# pad"] * 120
            rbf_test_lines[74] = '        self.restart_node(0, extra_args=["-walletrbf=0"])'
            rbf_test_lines[87] = '        wallet.fundrawtransaction(raw_tx_hex)["hex"]'

            head_sha = _init_repo(
                repo,
                {
                    "src/rpc/rawtransaction_util.cpp": "\n".join(rawtx_lines) + "\n",
                    "src/wallet/rpc/spend.cpp": "\n".join(spend_lines) + "\n",
                    "test/functional/wallet_deprecated_rbf.py": "\n".join(rbf_test_lines) + "\n",
                },
            )

            # 1. Adjacent backticked citations on the same line must not invert inline code spans
            # 2. Multi-range comma citations (:75,88-117 and :60,162,181-182) check symbol union
            # 3. Proposed-fix prescription ("use `rbf.value_or(pwallet->m_signal_rbf)`") skips symbol_mismatch
            clean_review = (
                "- Inside `AddInputs` (`src/rpc/rawtransaction_util.cpp:60`), `rbf.value_or(true)` "
                "defaults sequences to `MAX_BIP125_RBF_SEQUENCE`, while `ConstructTransaction` "
                "(`src/rpc/rawtransaction_util.cpp:181-182`) skips the check because `rbf.has_value()` is `false`.\n"
                "- **Unverified positive overrides (`test/functional/wallet_deprecated_rbf.py:75,88-117`):** "
                "Line 88 calls `wallet.fundrawtransaction(raw_tx_hex)`.\n"
                "- Verified against `ConstructTransaction` (`src/rpc/rawtransaction_util.cpp:60,162,181-182`) "
                "and `SignalsOptInRBF`.\n"
                "- **Fix:** In `sendall` (`src/wallet/rpc/spend.cpp:1556`), use `rbf.value_or(pwallet->m_signal_rbf)`.\n"
            )
            self.assertEqual(
                verify_review_citations(clean_review, repo_root=repo, head_sha=head_sha),
                [],
            )

            # Multi-range citation MUST still flag an out-of-bounds secondary range
            oob_multi = "- Checks `raw_tx_hex` at `test/functional/wallet_deprecated_rbf.py:75,88-999`.\n"
            oob_issues = verify_review_citations(oob_multi, repo_root=repo, head_sha=head_sha)
            self.assertEqual(len(oob_issues), 1)
            self.assertEqual(oob_issues[0].kind, "out_of_bounds")

            # Proposed-fix sentence MUST still flag out-of-bounds line numbers
            oob_fix = "- **Fix:** In `sendall` (`src/wallet/rpc/spend.cpp:9999`), use `rbf.value_or(true)`.\n"
            oob_fix_issues = verify_review_citations(oob_fix, repo_root=repo, head_sha=head_sha)
            self.assertEqual(len(oob_fix_issues), 1)
            self.assertEqual(oob_fix_issues[0].kind, "out_of_bounds")

    def test_pr54_multi_citation_clause_isolation_and_lowercase_call_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            py_lines = ["# pad"] * 260
            py_lines[21] = "NSEEDS=512"
            py_lines[23] = "MAX_SEEDS_PER_ASN = {"
            py_lines[26] = "}"
            py_lines[31] = "PATTERN_IPV6 = re.compile(r'^\\[([\\da-f:]+)]:(\\d{1,5})$', re.IGNORECASE)"
            py_lines[56] = "def parseline(line: str):"
            py_lines[74] = "        m = PATTERN_IPV6.match(sline[0])"
            py_lines[93] = "            ipstr = m.group(1)"
            py_lines[96] = "            sortkey = ipstr"
            py_lines[138] = "def dedup(ips: list[dict]) -> list[dict]:"
            py_lines[145] = "    return list(d.values())"
            py_lines[147] = "def filtermultiport(ips: list[dict]) -> list[dict]:"
            py_lines[152] = "    return [v[0] for (_, v) in hist.items()]"
            py_lines[160] = "def filterbyasn(asmap, ips, max_per_asn, max_per_net):"
            py_lines[176] = "        asn = asmap.lookup(ip['ip'])"
            py_lines[187] = "    result.extend(ips_onion[0:max_per_net])"
            py_lines[189] = "    result.extend(ips_cjdns[0:max_per_net])"
            py_lines[229] = "    ips = dedup(ips)"
            py_lines[248] = "    ips = [ip for ip in ips if PATTERN_AGENT.match(ip['agent'])]"
            py_lines[251] = "    ips.sort(key=lambda x: (x['uptime'], x['lastsuccess'], x['ip']), reverse=True)"
            py_lines[256] = "    ips = filterbyasn(asmap, ips, MAX_SEEDS_PER_ASN, NSEEDS)"

            head_sha = _init_repo(
                repo,
                {"contrib/seeds/makeseeds.py": "\n".join(py_lines) + "\n"},
            )

            # Exact PR #54 multi-citation paragraph must produce ZERO false positives
            clean_pr54 = (
                "**Operational note:** `dedup()` (`contrib/seeds/makeseeds.py:139-146`) collapses `(ip, port)` "
                "by strictly larger `lastsuccess` *before* enforcing `minblocks`/`service`/`uptime`/`PATTERN_AGENT` "
                "filters (`contrib/seeds/makeseeds.py:230-249`), does not canonicalize IPv6 text (`PATTERN_IPV6` "
                "is case-insensitive at `contrib/seeds/makeseeds.py:32`, while `parseline` keeps raw `ipstr`/`sortkey` "
                "in `contrib/seeds/makeseeds.py:94,97`, so differing IPv6 formatting across crawlers bypasses "
                "`dedup()` and `filtermultiport()` in `contrib/seeds/makeseeds.py:139-146,148-153`), and global "
                "ranking by `(uptime, lastsuccess, ip)` descending (`contrib/seeds/makeseeds.py:252`) feeds "
                "`filterbyasn()` where Onion/I2P/CJDNS slices have no ASN cap up to `NSEEDS = 512` "
                "(`contrib/seeds/makeseeds.py:188-190`, unlike clearnet `MAX_SEEDS_PER_ASN` at "
                "`contrib/seeds/makeseeds.py:24-27,177`). Maintainers should confirm against `parseline()` "
                "(`contrib/seeds/makeseeds.py:57-137`).\n"
            )
            self.assertEqual(
                verify_review_citations(clean_pr54, repo_root=repo, head_sha=head_sha),
                [],
            )

            # Genuine drift on explicit lowercase function call `dedup()` MUST still be caught
            drifted_call = "- `dedup()` (`contrib/seeds/makeseeds.py:130-135`) collapses duplicates.\n"
            call_issues = verify_review_citations(drifted_call, repo_root=repo, head_sha=head_sha)
            self.assertEqual([i.raw_citation for i in call_issues], ["contrib/seeds/makeseeds.py:130-135"])
            self.assertEqual(call_issues[0].kind, "symbol_mismatch")
            self.assertIn(139, call_issues[0].suggested_lines)

            # Genuine drift on `MAX_SEEDS_PER_ASN` after `, unlike` MUST still be caught
            drifted_right = (
                "- Slices have no cap (`contrib/seeds/makeseeds.py:188-190`, "
                "unlike `MAX_SEEDS_PER_ASN` at `contrib/seeds/makeseeds.py:10`).\n"
            )
            right_issues = verify_review_citations(drifted_right, repo_root=repo, head_sha=head_sha)
            self.assertEqual([i.raw_citation for i in right_issues], ["contrib/seeds/makeseeds.py:10"])
            self.assertIn(24, right_issues[0].suggested_lines)

    def test_pr120_multi_file_compound_subject_plural_predicate_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            val_cpp = ["// pad"] * 1770
            val_cpp[1740] = "MempoolAcceptResult ProcessTrim() {"
            val_cpp[1764] = "}"

            val_h = ["// pad"] * 175
            val_h[163] = "/** Doc update for package trim */"
            val_h[164] = "struct MempoolAcceptResult;"

            txm_cpp = ["// pad"] * 130
            txm_cpp[111] = "const bool valid_or_reconsiderable{atmp_result.m_result_type == MempoolAcceptResult::ResultType::VALID};"
            txm_cpp[113] = "if (atmp_result.m_effective_feerate.has_value() != valid_or_reconsiderable) {"
            txm_cpp[114] = '    return strprintf("tx %s result should %shave m_effective_feerate", wtxid);'
            txm_cpp[120] = "}"

            head_sha = _init_repo(
                repo,
                {
                    "src/validation.cpp": "\n".join(val_cpp) + "\n",
                    "src/validation.h": "\n".join(val_h) + "\n",
                    "src/test/util/txmempool.cpp": "\n".join(txm_cpp) + "\n",
                },
            )

            # Exact PR #120 compound-subject rollup sentence must NOT bind `MempoolAcceptResult` to txmempool.cpp:114-121
            pr120_sentence = (
                "  - Production logic in `src/validation.cpp:1741-1765` and doc/helper updates in "
                "`src/validation.h:164-165` and `src/test/util/txmempool.cpp:114-121` are sound, "
                "race-free, and preserve `MempoolAcceptResult` and RPC invariants.\n"
            )
            self.assertEqual(
                verify_review_citations(pr120_sentence, repo_root=repo, head_sha=head_sha),
                [],
            )

            # Single-file citation with `are` MUST still be checked
            single_file = "- Lines `src/test/util/txmempool.cpp:114-121` are `MempoolAcceptResult` checks.\n"
            issues_single = verify_review_citations(single_file, repo_root=repo, head_sha=head_sha)
            self.assertEqual([i.raw_citation for i in issues_single], ["src/test/util/txmempool.cpp:114-121"])

            # Distinct file in a PREVIOUS sentence MUST NOT suppress checking in the next sentence
            separate_sent = (
                "- See `src/validation.cpp:1741-1765`. "
                "Lines `src/test/util/txmempool.cpp:114-121` are `MempoolAcceptResult` checks.\n"
            )
            issues_sep = verify_review_citations(separate_sent, repo_root=repo, head_sha=head_sha)
            self.assertEqual([i.raw_citation for i in issues_sep], ["src/test/util/txmempool.cpp:114-121"])

            # Multi-file direct-action verb and progressive action MUST still be checked
            for active_case in (
                "- Both `src/validation.cpp:1741-1765` and `src/test/util/txmempool.cpp:114-121` check `MempoolAcceptResult`.\n",
                "- Both `src/validation.cpp:1741-1765` and `src/test/util/txmempool.cpp:114-121` are checking `MempoolAcceptResult`.\n",
            ):
                issues_act = verify_review_citations(active_case, repo_root=repo, head_sha=head_sha)
                self.assertEqual(
                    [i.raw_citation for i in issues_act],
                    ["src/test/util/txmempool.cpp:114-121"],
                    msg=active_case,
                )

            # Out-of-bounds line on last item of compound subject MUST still be caught
            oob_case = (
                "- Updates in `src/validation.h:164-165` and `src/test/util/txmempool.cpp:999` "
                "are sound and preserve `MempoolAcceptResult`.\n"
            )
            issues_oob = verify_review_citations(oob_case, repo_root=repo, head_sha=head_sha)
            self.assertEqual(len(issues_oob), 1)
            self.assertEqual(issues_oob[0].kind, "out_of_bounds")

    def test_pr120_cross_comma_clause_isolation_and_compact_summary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            val_cpp = ["// pad"] * 1770
            val_cpp[1392] = "    // AcceptSingleTransactionInternal trim path"
            val_cpp[1393] = '    return MempoolAcceptResult::FeeFailure(TxValidationResult::TX_RECONSIDERABLE, "mempool full");'
            val_cpp[1594] = "    auto single_res = AcceptSingleTransactionInternal(tx);"
            val_cpp[1729] = '    // multi-tx subpackage FeeFailure branch'
            val_cpp[1730] = '    return MempoolAcceptResult::FeeFailure(TxValidationResult::TX_RECONSIDERABLE, "mempool full");'
            val_cpp[1740] = "    // loop 2 eviction handling"
            val_cpp[1750] = "    if (it->second.m_result_type == MempoolAcceptResult::ResultType::VALID) {"
            val_cpp[1754] = "        MempoolAcceptResult new_result = MempoolAcceptResult::FeeFailure(state, feerate, wtxids);"
            val_cpp[1764] = "    }"

            head_sha = _init_repo(
                repo,
                {"src/validation.cpp": "\n".join(val_cpp) + "\n"},
            )

            # Exact PR #120 Cross-Review Reconciliation sentence: [C1] (1741-1765) must NOT steal
            # `AcceptSingleTransactionInternal()` across the comma predicate belonging to [C2] (1393-1394).
            pr120_reconcile = (
                "  - Verified the production change in `src/validation.cpp:1741-1765` is memory- and optional-safe, "
                "matches `AcceptSingleTransactionInternal()`'s `TX_RECONSIDERABLE` `FeeFailure()` return "
                "(`src/validation.cpp:1393-1394`) and the multi-tx subpackage `FeeFailure()` branch "
                "(`src/validation.cpp:1730-1737`), preserves `submitpackage` RPC output.\n"
            )
            self.assertEqual(
                verify_review_citations(pr120_reconcile, repo_root=repo, head_sha=head_sha),
                [],
            )

            # Symmetric left-side check: [C2] (1393-1394) must NOT steal `ResultType` from [C1]'s clause before `, matches`
            sym_clause = (
                "- In `src/validation.cpp:1741-1765` checks `ResultType`, "
                "matches `AcceptSingleTransactionInternal()`'s `FeeFailure()` (`src/validation.cpp:1393-1394`).\n"
            )
            self.assertEqual(
                verify_review_citations(sym_clause, repo_root=repo, head_sha=head_sha),
                [],
            )

            # True positives MUST still be caught:
            # 1. Leading prepositional citation ("In file:L, `WrongSym` ...")
            prep_bad = (
                "- In `src/validation.cpp:1741-1765`, `AcceptSingleTransactionInternal()` is invoked, "
                "and `src/validation.cpp:1393-1394` returns `FeeFailure()`.\n"
            )
            prep_issues = verify_review_citations(prep_bad, repo_root=repo, head_sha=head_sha)
            self.assertEqual([i.raw_citation for i in prep_issues], ["src/validation.cpp:1741-1765"])
            self.assertEqual(prep_issues[0].kind, "symbol_mismatch")

            # 2. Drifted [C2] in PR #120 sentence MUST still be caught
            c2_bad = (
                "  - Verified the production change in `src/validation.cpp:1741-1765` is memory- and optional-safe, "
                "matches `AcceptSingleTransactionInternal()`'s `TX_RECONSIDERABLE` `FeeFailure()` return "
                "(`src/validation.cpp:100-101`).\n"
            )
            c2_issues = verify_review_citations(c2_bad, repo_root=repo, head_sha=head_sha)
            self.assertEqual([i.raw_citation for i in c2_issues], ["src/validation.cpp:100-101"])

            # 3. Compact issue summary formatter includes citation, kind, symbol, and suggested line
            compact = format_citation_issues_compact(prep_issues)
            self.assertIn("src/validation.cpp:1741-1765(symbol_mismatch:", compact)
            self.assertIn("AcceptSingleTransactionInternal", compact)
            self.assertIn("->L", compact)
            self.assertEqual(format_citation_issues_compact([]), "")


if __name__ == "__main__":
    unittest.main()
