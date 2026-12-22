"""Unit tests for bitcoin_review_bot.citation_verify."""

from __future__ import annotations

import tempfile
import time
import unittest
from pathlib import Path

from bitcoin_review_bot.citation_verify import (
    _DECL_HEADER_RE,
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
            # must NOT let the refutation cue bleed into `file:B`:
            # - `from A to B` on a blank target line is caught deterministically via `blank_or_brace_line`
            #   with surrounding context snippet showing the real declaration at L236.
            # - `(A -> B)` also inherits `Symbol` across the arrow and catches both blank and non-blank drifts.
            key_lines = ["// header\n"] * 234 + ["\n", "void GenerateRandomKey();\n"]
            key_sha = _commit_files(repo, {"src/key.h": "".join(key_lines)}, "Add key.h")
            bad_adjust_from_to = (
                "- Corrected `GenerateRandomKey` from `src/key.h:236` to `src/key.h:235`.\n"
            )
            issues_from_to = verify_review_citations(bad_adjust_from_to, repo_root=repo, head_sha=key_sha)
            self.assertEqual([i.raw_citation for i in issues_from_to], ["src/key.h:235"])
            self.assertEqual(issues_from_to[0].kind, "blank_or_brace_line")
            self.assertIn("236: void GenerateRandomKey();", issues_from_to[0].cited_snippet)

            bad_adjust_arrow = (
                "- Adjusted `GenerateRandomKey` (`src/key.h:236` -> `src/key.h:235`).\n"
            )
            issues_arrow = verify_review_citations(bad_adjust_arrow, repo_root=repo, head_sha=key_sha)
            self.assertEqual([i.raw_citation for i in issues_arrow], ["src/key.h:235"])
            self.assertEqual(issues_arrow[0].kind, "symbol_mismatch")
            self.assertEqual(issues_arrow[0].suggested_lines, (236,))

            bad_adjust_arrow_nonblank = (
                "- Adjusted `GenerateRandomKey` (`src/key.h:236` -> `src/key.h:234`).\n"
            )
            issues_arrow_nb = verify_review_citations(bad_adjust_arrow_nonblank, repo_root=repo, head_sha=key_sha)
            self.assertEqual([i.raw_citation for i in issues_arrow_nb], ["src/key.h:234"])
            self.assertEqual(issues_arrow_nb[0].kind, "symbol_mismatch")
            self.assertEqual(issues_arrow_nb[0].suggested_lines, (236,))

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

            # Wide-prose verb phrases do NOT sweep symbols across English verbs
            for prose_case in (
                "- Lines `src/test/util/txmempool.cpp:114-121` are `MempoolAcceptResult` checks.\n",
                "- Both `src/validation.cpp:1741-1765` and `src/test/util/txmempool.cpp:114-121` check `MempoolAcceptResult`.\n",
            ):
                self.assertEqual(
                    verify_review_citations(prose_case, repo_root=repo, head_sha=head_sha),
                    [],
                    msg=prose_case,
                )

            # Immediately bound symbol mismatch on txmempool.cpp:114-121 MUST still be caught
            direct_bad = (
                "- See `src/validation.cpp:1741-1765`. "
                "`MempoolAcceptResult` (`src/test/util/txmempool.cpp:114-121`) is checked.\n"
            )
            issues_direct = verify_review_citations(direct_bad, repo_root=repo, head_sha=head_sha)
            self.assertEqual([i.raw_citation for i in issues_direct], ["src/test/util/txmempool.cpp:114-121"])
            self.assertEqual(issues_direct[0].kind, "symbol_mismatch")
            self.assertIn(112, issues_direct[0].suggested_lines)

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

            # Strict immediate-binding checks:
            # 1. Comma-separated prose ("In file:L, `Sym` ...") does NOT sweep across commas
            comma_prose = (
                "- In `src/validation.cpp:1741-1765`, `AcceptSingleTransactionInternal()` is invoked, "
                "and `src/validation.cpp:1393-1394` returns `FeeFailure()`.\n"
            )
            self.assertEqual(verify_review_citations(comma_prose, repo_root=repo, head_sha=head_sha), [])

            # 2. Immediately bound symbol drift MUST still be caught
            bound_bad = (
                "- `AcceptSingleTransactionInternal()` (`src/validation.cpp:1741-1765`) is invoked, "
                "and `FeeFailure()` (`src/validation.cpp:100-101`) returns.\n"
            )
            bound_issues = verify_review_citations(bound_bad, repo_root=repo, head_sha=head_sha)
            self.assertEqual(
                [i.raw_citation for i in bound_issues],
                ["src/validation.cpp:1741-1765", "src/validation.cpp:100-101"],
            )
            self.assertEqual(bound_issues[0].kind, "symbol_mismatch")
            self.assertEqual(bound_issues[1].kind, "symbol_mismatch")

            # 3. Compact issue summary formatter includes citation, kind, symbol, and suggested line
            compact = format_citation_issues_compact(bound_issues[:1])
            self.assertIn("src/validation.cpp:1741-1765(symbol_mismatch:", compact)
            self.assertIn("AcceptSingleTransactionInternal", compact)
            self.assertIn("->L", compact)
            self.assertEqual(format_citation_issues_compact([]), "")

    def test_pr122_decl_header_templates_destructors_annotations_and_wrapped_signatures(self) -> None:
        # Direct _DECL_HEADER_RE checks: positive cases
        for header in (
            "std::vector<std::pair<Wtxid, NodeId>> TxOrphanageImpl::AddChildrenToWorkSet(const CTransaction& tx, FastRandomContext& rng)",
            "BasicTestingSetup::~BasicTestingSetup()",
            "virtual ~TxOrphanage() {",
            "BasicTestingSetup::BasicTestingSetup(const ChainType chain_type, const std::vector<const char*>& extra_args)",
            "void TxOrphanageImpl::EraseTxInternal(const Wtxid& wtxid) EXCLUSIVE_LOCKS_REQUIRED(m_mutex)",
            "void Foo() const LOCKS_EXCLUDED(cs_main) NO_THREAD_SAFETY_ANALYSIS LIFETIMEBOUND {",
            "void Foo() EXCLUSIVE_LOCKS_REQUIRED(m_chainman.GetMutex(), ::cs_main)",
            "void Foo() const noexcept(noexcept(bar())) override final {",
            "std::vector<std::pair<Wtxid, NodeId>> TxOrphanageImpl::AddChildrenToWorkSet(",
            "void TxOrphanageImpl::EraseTxInternal(const Wtxid& wtxid,",
            "std::function<void(const CTransaction&)> MakeCallback()",
            "template <typename K, typename V> std::map<K, std::vector<std::pair<K, V>>> Build(K k, V v)",
            "[[nodiscard]] bool CheckBlock(const CBlock& block) const",
            "bool CWallet::operator==(const CWallet& other) const {",
            "bool Cmp::operator()(const int& a, const int& b) const {",
            "explicit operator bool() const noexcept {",
            "auto Foo(int x) const -> std::pair<Wtxid, NodeId> {",
            "std::optional<std::pair<int, std::vector<std::span<const unsigned char>>>> MatchMultiA(const CScript& script)",
            "inline std::vector<std::common_type_t<Args...>> MakeVec(Args&&... args)",
            "std::unique_ptr<unsigned char[]> AllocBuf(size_t n)",
            "decltype(auto) CustomReadField(TypeList<LocalType> t)",
            'extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)',
            'consteval uint64_t operator""_MiB(unsigned long long mebibytes)',
            "class SCOPED_LOCKABLE UniqueLock : public MutexType::unique_lock",
            "class MY_ALLCAPS_CLASS : public Base {",
            "inline namespace hex_literals {",
            "class DerivedClass :",
            "std::vector<int> Empty() const { return {}; }",
            "MyWidget::MyWidget() : m_map{{1, 2}}",
            "void CheckInt(T x) requires std::integral<T> || std::floating_point<T>",
        ):
            self.assertIsNotNone(_DECL_HEADER_RE.match(header), msg=f"Should match: {header}")

        # Direct _DECL_HEADER_RE checks: ordinary statements/calls/prototypes must NOT match
        for non_header in (
            "    if (cond) {",
            "    else if (cond) {",
            "    while (cond) {",
            "    for (const auto& x : vec) {",
            "    switch (val) {",
            "    catch (const std::exception& e) {",
            "    return Foo(x)",
            "    return Foo(x,",
            "    LogConnectFailure(",
            "    MempoolAcceptResult::FeeFailure(",
            "    std::make_unique<Foo>(",
            "    BOOST_CHECK_EQUAL(a,",
            "    foo, bar(x)",
            "    auto x = Foo(y)",
            "    obj.Method(x)",
            "    ptr->Method(x)",
            "    a && CheckSomething(x)) {",
            "    a && CheckSomething(x)",
            "    total * ComputeFee(tx,",
            "    mask & CheckFlags(tx)",
            "    a * static_cast<int>(x)",
            "    EXCLUSIVE_LOCKS_REQUIRED(m_mutex) {",
            "    WITH_LOCK(cs_main) {",
            "    LIMITED_WHILE(cond, 64) {",
            "    void GenerateRandomKey();",
            "    struct MempoolAcceptResult;",
            "    virtual ~TxOrphanage() = default;",
            "    BOOST_AUTO_TEST_SUITE_END()",
        ):
            self.assertIsNone(_DECL_HEADER_RE.match(non_header), msg=f"Must NOT match: {non_header}")

        # ReDoS guard: pathological non-matching lines (including whitespace runs) must finish in milliseconds
        for evil in (
            "void foo() " + "-> a " * 60 + ";",
            "void foo() -> " + " " * 300 + ";",
            "void foo() requires " + " " * 300 + ";",
            "void foo() : " + " " * 300 + ";",
            "void foo() : " + " " * 150 + "a{}" + " " * 150 + ";",
            "Foo() : " + " " * 300 + ";",
            "class Foo : " + " " * 300 + ";",
            "void foo() " + "const " * 60 + ";",
            "void foo() " + "&" * 80 + ";",
            "void foo() " + "EXCLUSIVE_LOCKS_REQUIRED(a(b)) " * 40 + ";",
            "inline " * 80 + ";",
            "std::foo<" + "<a>" * 60 + ";",
            "std::foo<" + "(a)" * 60 + ";",
            "void foo(" + "((a))" * 60 + ";",
            "void foo(a," + " " * 300 + ";",
            "void foo() : " + "m_x{1}, " * 60 + ";",
            "a " * 120 + ";",
            "a::" * 100 + "b();",
        ):
            t0 = time.perf_counter()
            _DECL_HEADER_RE.match(evil)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self.assertLess(elapsed_ms, 100.0, msg=f"ReDoS regression ({elapsed_ms:.1f}ms) on {evil[:60]!r}")

        # End-to-end verification against repository files
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            txo = ["// pad"] * 650
            txo[79] = "    void ProtoOnly(int a,"
            txo[80] = "                   int b)"
            txo[81] = "        EXCLUSIVE_LOCKS_REQUIRED(m_mutex);"
            txo[82] = "    int m_other_field{0};"

            # AddChildrenToWorkSet at L553 (comma in nested template return type)
            txo[552] = "std::vector<std::pair<Wtxid, NodeId>> TxOrphanageImpl::AddChildrenToWorkSet(const CTransaction& tx, FastRandomContext& rng)"
            txo[553] = "{"
            txo[554] = "    // scan outpoint map"
            txo[555] = "    auto it = m_outpoint_to_orphan_it.begin();"
            txo[559] = "    return {};"
            txo[560] = "}"

            # Wrapped multi-line signature ending in `(` with trailing annotation
            txo[569] = "std::vector<std::pair<Wtxid, NodeId>> TxOrphanageImpl::WrappedOpenParen("
            txo[570] = "    const CTransaction& tx,"
            txo[571] = "    FastRandomContext& rng) LOCKS_EXCLUDED(cs_main) NO_THREAD_SAFETY_ANALYSIS"
            txo[572] = "{"
            txo[575] = "    return {};"
            txo[576] = "}"

            # Wrapped multi-line signature ending in `,` + inline /* comment */ before `(` + trailing // comment
            txo[579] = "/* helper */ void TxOrphanageImpl::WrappedComma(const Wtxid& wtxid, // comment"
            txo[580] = "                                                bool handover_reconsider) EXCLUSIVE_LOCKS_REQUIRED(m_mutex)"
            txo[581] = "{"
            txo[584] = "    int local_only = 1;"
            txo[588] = "    AssertLockHeld(m_mutex);"
            txo[589] = "    if (handover_reconsider) { return; }"
            txo[590] = "}"

            # Split-line return type (return type on preceding line)
            txo[599] = "std::vector<std::pair<Wtxid, NodeId>>"
            txo[600] = "TxOrphanageImpl::SplitReturnMethod(const CTransaction& tx) const LIFETIMEBOUND"
            txo[601] = "{"
            txo[604] = "    return {};"
            txo[605] = "}"

            # Multi-line local variable direct-init (must NOT be misread as a function declaration!)
            txo[610] = "void CallerFunc() {"
            txo[611] = "    CTxIn LocalDirectInit("
            txo[612] = "        outpoint,"
            txo[613] = "        seq);"
            txo[614] = "    int after_init = 1;"
            txo[615] = "}"

            # Real Bitcoin Core patterns: 4-level templates, variadic templates, split-line free func,
            # FUZZ_TARGET with lambda init, LOCKABLE class, C++20 requires, and multi-line inline-closed ctor
            extra_cpp = [
                "std::optional<std::pair<int, std::vector<std::span<const unsigned char>>>> MatchMultiA(const CScript& script)",  # 1
                "{",  # 2
                "    return std::nullopt;",  # 3
                "}",  # 4
                "template <typename... Args>",  # 5
                "inline std::vector<std::common_type_t<Args...>> MakeVec(Args&&... args)",  # 6
                "{",  # 7
                "    return {};",  # 8
                "}",  # 9
                "static CScript",  # 10
                "sign_multisig(const CScript& scriptPubKey, int whichIn)",  # 11
                "{",  # 12
                "    return {};",  # 13
                "}",  # 14
                "FUZZ_TARGET(dbwrapper_threaded, .init = [] { static auto setup{MakeNoLogFileContext<>()}; })",  # 15
                "{",  # 16
                "    int x = 1;",  # 17
                "}",  # 18
                "class SCOPED_LOCKABLE UniqueLock : public MutexType::unique_lock",  # 19
                "{",  # 20
                "    int m_x = 1;",  # 21
                "};",  # 22
                "template <typename T>",  # 23
                "void CheckInt(T x) requires std::integral<T> || std::floating_point<T>",  # 24
                "{",  # 25
                "    int y = 1;",  # 26
                "}",  # 27
                "MyCtor::MyCtor(int a, int b) :",  # 28
                "    m_alpha{a},",  # 29
                "    m_beta{b}",  # 30
                "{}",  # 31
                "int after_ctor = 1;",  # 32
                "class MyGen {",  # 33
                "    MyGen():",  # 34
                "        m_prefix(GenerateUniquePrefix()) {",  # 35
                "        int k = 1;",  # 36
                "        int m = 2;",  # 37
                "    }",  # 38
                "};",  # 39
                "void FuzzLoop() {",  # 40
                "    LIMITED_WHILE(cond, 64) {",  # 41
                "        int a = 1;",  # 42
                "        int b = 2;",  # 43
                "    }",  # 44
                "}",  # 45
                "void CommentPyDef() {",  # 46
                "/*",  # 47
                "def FakeHelper():",  # 48
                "    doc",  # 49
                "    */",  # 50
                "    int v = 1;",  # 51
                "}",  # 52
            ]

            setup = ["// setup"] * 280
            setup[220] = "BasicTestingSetup::BasicTestingSetup("
            setup[221] = "    const ChainType chain_type,"
            setup[222] = "    const std::vector<const char*>& extra_args)"
            setup[223] = "    : m_node{},"
            setup[224] = "      m_args(extra_args)"
            setup[225] = "{"
            setup[229] = "    SetupEnvironment();"
            setup[230] = "}"
            setup[252] = "BasicTestingSetup::~BasicTestingSetup()"
            setup[253] = "{"
            setup[259] = "    g_insecure_rand_ctx.Reseed();"
            setup[264] = "}"

            head_sha = _init_repo(
                repo,
                {
                    "src/node/txorphanage.cpp": "\n".join(txo) + "\n",
                    "src/test/util/setup_common.cpp": "\n".join(setup) + "\n",
                    "src/node/extra.cpp": "\n".join(extra_cpp) + "\n",
                },
            )

            clean = (
                "- `AddChildrenToWorkSet` (`src/node/txorphanage.cpp:560`) returns the workset.\n"
                "- `src/node/txorphanage.cpp:553` iterates `m_outpoint_to_orphan_it`.\n"
                "- `WrappedOpenParen` (`src/node/txorphanage.cpp:576`) returns empty.\n"
                "- `WrappedComma` (`src/node/txorphanage.cpp:585`) initializes local state.\n"
                "- `SplitReturnMethod` (`src/node/txorphanage.cpp:605`) returns empty.\n"
                "- `BasicTestingSetup` (`src/test/util/setup_common.cpp:230`) calls setup.\n"
                "- `BasicTestingSetup::~BasicTestingSetup()` (`src/test/util/setup_common.cpp:260`) reseeds.\n"
                "- `MatchMultiA` (`src/node/extra.cpp:3`) returns nullopt.\n"
                "- `MakeVec` (`src/node/extra.cpp:8`) returns empty.\n"
                "- `sign_multisig` (`src/node/extra.cpp:13`) returns empty.\n"
                "- `dbwrapper_threaded` (`src/node/extra.cpp:17`) initializes x.\n"
                "- `UniqueLock` (`src/node/extra.cpp:21`) stores member.\n"
                "- `CheckInt` (`src/node/extra.cpp:26`) initializes y.\n"
                "- `MyCtor` (`src/node/extra.cpp:30`) initializes member.\n"
                "- `src/node/extra.cpp:28` sets `m_beta`.\n"
            )
            self.assertEqual(verify_review_citations(clean, repo_root=repo, head_sha=head_sha), [])

            # Negative checks: prototypes, variable inits, lock annotations, parameter names, member-init
            # continuations, loop macros, FUZZ_TARGET lambda init helpers, and C++ comment `def` must NOT exempt drifts
            for review_line, expected_raw in (
                ("- `ProtoOnly` (`src/node/txorphanage.cpp:83`) initializes field.\n", "src/node/txorphanage.cpp:83"),
                ("- `LocalDirectInit` (`src/node/txorphanage.cpp:615`) sets variable.\n", "src/node/txorphanage.cpp:615"),
                ("- Asserts `m_mutex` at `src/node/txorphanage.cpp:585`.\n", "src/node/txorphanage.cpp:585"),
                ("- Checks `handover_reconsider` at `src/node/txorphanage.cpp:585`.\n", "src/node/txorphanage.cpp:585"),
                ("- Off-by-1 bare brace `AddChildrenToWorkSet` (`src/node/txorphanage.cpp:554-560`).\n", "src/node/txorphanage.cpp:554-560"),
                ("- Off-by-1 bare brace `WrappedOpenParen` (`src/node/txorphanage.cpp:573-576`).\n", "src/node/txorphanage.cpp:573-576"),
                ("- Calls `MakeNoLogFileContext` at `src/node/extra.cpp:17`.\n", "src/node/extra.cpp:17"),
                ("- Inside `MyCtor` (`src/node/extra.cpp:32`), sets variable.\n", "src/node/extra.cpp:32"),
                ("- Off-by-1 bare empty body `MyCtor` (`src/node/extra.cpp:31`).\n", "src/node/extra.cpp:31"),
                ("- Uses `m_prefix` at `src/node/extra.cpp:37`.\n", "src/node/extra.cpp:37"),
                ("- Uses `LIMITED_WHILE` at `src/node/extra.cpp:43`.\n", "src/node/extra.cpp:43"),
                ("- Calls `FakeHelper` at `src/node/extra.cpp:51`.\n", "src/node/extra.cpp:51"),
            ):
                issues = verify_review_citations(review_line, repo_root=repo, head_sha=head_sha)
                self.assertEqual([i.raw_citation for i in issues], [expected_raw], msg=review_line)
                self.assertEqual(issues[0].kind, "symbol_mismatch", msg=review_line)

    def test_pr122_true_enclosing_declaration_and_scope_boundaries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            txo = ["// pad"] * 600
            # Namespace with unindented functions (Bitcoin Core style)
            txo[19] = "namespace orphan_ns {"
            txo[20] = "void ShortFunc() {"
            txo[21] = "    int a = 1;"
            txo[22] = "}"
            txo[23] = "void LaterInNamespace() {"
            txo[24] = "    UniqueLaterSymbol();"
            txo[25] = "}"
            txo[26] = "} // namespace orphan_ns"
            txo[28] = "void OutsideNamespace() {"
            txo[29] = "    int z = 0;"
            txo[30] = "}"

            # Class with single-line inline method + member field
            txo[49] = "class TxOrphanageImpl final : public TxOrphanage {"
            txo[50] = "    void InlineOneLiner() { DoInline(); }"
            txo[51] = "    int m_member_field{0};"
            txo[52] = "};"
            txo[54] = "void AfterClassFunc() { int k = 0; }"

            # Function with #ifdef unbalanced braces followed by sibling at same indentation
            txo[79] = "void IfdefLeaker() {"
            txo[80] = "#ifdef WIN32"
            txo[81] = "    if (cond_a) {"
            txo[82] = "#else"
            txo[83] = "    if (cond_b) {"
            txo[84] = "#endif"
            txo[85] = "        work();"
            txo[86] = "    }"
            txo[87] = "}"
            txo[89] = "void SiblingAfterIfdef() {"
            txo[90] = "    int sibling_line = 1;"
            txo[91] = "}"

            # Function with #ifdef unbalanced braces followed by a class at same indentation
            txo[94] = "void IfdefBeforeClass() {"
            txo[95] = "#ifdef WIN32"
            txo[96] = "    if (cond_a) {"
            txo[97] = "#else"
            txo[98] = "    if (cond_b) {"
            txo[99] = "#endif"
            txo[100] = "        work();"
            txo[101] = "    }"
            txo[102] = "}"
            txo[103] = "class ClassAfterIfdef {"
            txo[104] = "    void InnerMethod() {"
            txo[105] = "        int inner_line = 1;"
            txo[106] = "    }"
            txo[107] = "};"

            # PR #122 EraseTxInternal: declared L407, cited 417-421 (with digit sep & raw string `}`), closer call L429
            txo[406] = "void TxOrphanageImpl::EraseTxInternal(const Wtxid& wtxid) EXCLUSIVE_LOCKS_REQUIRED(m_mutex)"
            txo[407] = "{"
            txo[412] = "    constexpr int64_t limit = 100'000'000;"
            txo[413] = '    const char* raw = R"DELIM( } )DELIM";'
            txo[414] = "    char brace = '}'; /* } */ // }"
            txo[416] = "    // sole-announcer path"
            txo[417] = "    auto it = m_orphans.find(wtxid);"
            txo[418] = "    if (it != m_orphans.end()) {"
            txo[419] = "        m_orphans.erase(it);"
            txo[420] = "    }"
            txo[423] = "}"
            txo[426] = "void TxOrphanageImpl::EraseTx(const Wtxid& wtxid)"
            txo[427] = "{"
            txo[428] = "    EraseTxInternal(wtxid);"
            txo[429] = "    int after_call = 1;"
            txo[430] = "}"

            # PR #122 LimitOrphans: declared L464, closer mention L470, lambda inside body, cited L535
            txo[463] = "size_t TxOrphanageImpl::LimitOrphans(unsigned int max_orphans, FastRandomContext& rng)"
            txo[464] = "{"
            txo[469] = "    // LimitOrphans evicts excess orphans"
            txo[480] = "    auto pred = [&]() {"
            txo[481] = "        return max_orphans > 0;"
            txo[482] = "    };"
            txo[534] = "    evicted += 1;"
            txo[544] = "}"

            boost_test = [
                "BOOST_FIXTURE_TEST_SUITE(txorphan_tests, BasicTestingSetup)",  # 1
                "BOOST_AUTO_TEST_CASE(test_eviction)",  # 2
                "{",  # 3
                "    int x = 1;",  # 4
                "}",  # 5
                "BOOST_AUTO_TEST_SUITE_END()",  # 6
                "void OutsideSuiteHelper() {",  # 7
                "    int y = 2;",  # 8
                "}",  # 9
            ]

            py_file = [
                "def multi_line_func(",  # 1
                "    arg_one: int,",  # 2
                "    arg_two: int,",  # 3
                ") -> str:",  # 4
                '    msg = """',  # 5
                "col-zero line inside triple quote",  # 6
                '"""',  # 7
                "    return msg",  # 8
                "",  # 9
                "def next_py_func() -> int:",  # 10
                "    return 42",  # 11
            ]

            head_sha = _init_repo(
                repo,
                {
                    "src/node/txorphanage.cpp": "\n".join(txo) + "\n",
                    "src/test/txorphan_tests.cpp": "\n".join(boost_test) + "\n",
                    "test/functional/p2p_orphan.py": "\n".join(py_file) + "\n",
                },
            )

            # True enclosing declarations must NOT be flagged
            clean = (
                "- `EraseTxInternal` (`src/node/txorphanage.cpp:417-421`) erases the entry.\n"
                "- `LimitOrphans` (`src/node/txorphanage.cpp:535`) increments eviction count.\n"
                "- `orphan_ns` (`src/node/txorphanage.cpp:25`) defines the helper.\n"
                "- `TxOrphanageImpl` (`src/node/txorphanage.cpp:52`) stores the member.\n"
                "- `txorphan_tests` (`src/test/txorphan_tests.cpp:4`) initializes `x`.\n"
                "- `multi_line_func` (`test/functional/p2p_orphan.py:8`) returns message.\n"
            )
            self.assertEqual(verify_review_citations(clean, repo_root=repo, head_sha=head_sha), [])

            # Ended/non-enclosing declarations MUST STILL be caught (no false negatives!)
            for review_line, expected_raw in (
                # EraseTxInternal ended at L424; L430 is inside EraseTx
                ("- Inside `EraseTxInternal` (`src/node/txorphanage.cpp:430`), work continues.\n", "src/node/txorphanage.cpp:430"),
                # Bare closing brace of EraseTxInternal at L424
                ("- `EraseTxInternal` (`src/node/txorphanage.cpp:424`) returns.\n", "src/node/txorphanage.cpp:424"),
                # ShortFunc ended at L23; L25 is in LaterInNamespace
                ("- Inside `ShortFunc` (`src/node/txorphanage.cpp:25`), something happens.\n", "src/node/txorphanage.cpp:25"),
                # Single-line decl header scan on ShortFunc (L21) must NOT bleed into LaterInNamespace (L25)
                ("- `src/node/txorphanage.cpp:21` (`UniqueLaterSymbol`).\n", "src/node/txorphanage.cpp:21"),
                # orphan_ns ended at L27; L30 is in OutsideNamespace
                ("- Inside `orphan_ns` (`src/node/txorphanage.cpp:30`), sets value.\n", "src/node/txorphanage.cpp:30"),
                # Single-line inline method InlineOneLiner does NOT enclose m_member_field at L52
                ("- Inside `InlineOneLiner` (`src/node/txorphanage.cpp:52`), sets field.\n", "src/node/txorphanage.cpp:52"),
                # TxOrphanageImpl class ended at L53; L55 is AfterClassFunc
                ("- Inside `TxOrphanageImpl` (`src/node/txorphanage.cpp:55`), sets value.\n", "src/node/txorphanage.cpp:55"),
                # IfdefLeaker ended before SiblingAfterIfdef at same indentation (even with unbalanced #ifdef braces)
                ("- Inside `IfdefLeaker` (`src/node/txorphanage.cpp:91`), sets value.\n", "src/node/txorphanage.cpp:91"),
                # IfdefBeforeClass ended before ClassAfterIfdef at same indentation (even with unbalanced #ifdef braces)
                ("- Inside `IfdefBeforeClass` (`src/node/txorphanage.cpp:106`), sets value.\n", "src/node/txorphanage.cpp:106"),
                # Boost test suite ended at BOOST_AUTO_TEST_SUITE_END (L6); L8 is OutsideSuiteHelper
                ("- Inside `txorphan_tests` (`src/test/txorphan_tests.cpp:8`), sets value.\n", "src/test/txorphan_tests.cpp:8"),
                # Python multi_line_func ended before next_py_func (L10); L11 is inside next_py_func
                ("- Inside `multi_line_func` (`test/functional/p2p_orphan.py:11`), returns 42.\n", "test/functional/p2p_orphan.py:11"),
            ):
                issues = verify_review_citations(review_line, repo_root=repo, head_sha=head_sha)
                self.assertEqual([i.raw_citation for i in issues], [expected_raw], msg=review_line)
                self.assertEqual(issues[0].kind, "symbol_mismatch", msg=review_line)

    def test_pr122_earlier_closed_parenthetical_anchor_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            txo = ["// pad"] * 780
            txo[659] = "void TxOrphanageImpl::EraseForPeer(NodeId peer) {"
            txo[660] = "    EraseTxInternal(wtxid);"
            txo[661] = "}"
            txo[739] = "void TxOrphanageImpl::SanityCheck() const"
            txo[740] = "{"
            txo[752] = "    Assert(m_peer_work_set_size == computed_size);"
            txo[759] = "    Assert(m_reconsiderable_wtxids.size() <= m_orphans.size());"
            txo[764] = "    Assert(m_orphans.size() >= 0);"
            txo[769] = "}"

            head_sha = _init_repo(
                repo,
                {"src/node/txorphanage.cpp": "\n".join(txo) + "\n"},
            )

            # 1. Exact PR #122 sentence (both backticked and unbackticked citation), nested parens,
            #    and >140-char earlier closed parenthetical must NOT steal `EraseTxInternal()`
            clean = (
                "- Something happened, whereas Mutant #12 deletes `m_reconsiderable_wtxids.erase(wtxid)` "
                "in the `handover_reconsider=true` sole-announcer path "
                "(newly unexercised by unit tests once `EraseTxInternal()` stopped taking that branch) "
                "and violates `SanityCheck()` (`src/node/txorphanage.cpp:753`).\n"
                "- Something happened, whereas Mutant #12 deletes `m_reconsiderable_wtxids.erase(wtxid)` "
                "in the `handover_reconsider=true` sole-announcer path "
                "(newly unexercised by unit tests once `EraseTxInternal()` stopped taking that branch) "
                "and violates `SanityCheck()` (src/node/txorphanage.cpp:753).\n"
                "- (Outer note (inner aside once `EraseTxInternal()` changed) violates `SanityCheck()` "
                "at `src/node/txorphanage.cpp:753`).\n"
                "- Context (" + ("word " * 30) + "once `EraseTxInternal()` stopped taking that branch) "
                "and violates `SanityCheck()` (`src/node/txorphanage.cpp:753`).\n"
            )
            self.assertEqual(verify_review_citations(clean, repo_root=repo, head_sha=head_sha), [])

            # 2. Genuine immediately-bound intra-function symbol drifts MUST STILL be caught!
            for drift_line in (
                "- `SanityCheck()` checks `m_reconsiderable_wtxids` (`src/node/txorphanage.cpp:765`).\n",
                "- `m_reconsiderable_wtxids` in `SanityCheck()` (`src/node/txorphanage.cpp:765`).\n",
                "- (See `SanityCheck()` checking `m_reconsiderable_wtxids` at `src/node/txorphanage.cpp:765`).\n",
                "- 1) `SanityCheck()` checks `m_reconsiderable_wtxids` (`src/node/txorphanage.cpp:765`).\n",
                "- Check ``foo(`)`` and `m_reconsiderable_wtxids` (`src/node/txorphanage.cpp:765`).\n",
            ):
                issues = verify_review_citations(drift_line, repo_root=repo, head_sha=head_sha)
                self.assertEqual(
                    [i.raw_citation for i in issues],
                    ["src/node/txorphanage.cpp:765"],
                    msg=drift_line,
                )
                self.assertEqual(issues[0].kind, "symbol_mismatch", msg=drift_line)
                self.assertIn(760, issues[0].suggested_lines, msg=drift_line)

    def test_blank_or_brace_line_deterministic_check_and_edge_cases(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            cpp_lines = [
                "class ExampleStruct",  # 1
                "{",  # 2
                "public:",  # 3
                "    void DoWork()",  # 4
                "    {",  # 5
                "        int x = 1;",  # 6
                "   ",  # 7 (whitespace-only blank line)
                "        if (x > 0) {",  # 8
                "            x += 1;",  # 9
                "        }",  # 10 (bare closing brace)
                "        // explanatory comment line",  # 11
                "    }",  # 12 (bare closing brace of DoWork)
                "};",  # 13 (bare closing struct brace)
                "} // namespace example",  # 14 (brace with comment -> valid)
                "",  # 15 (empty blank line)
                "void GenerateRandomKey();",  # 16
            ]
            head_sha = _init_repo(
                repo,
                {"src/example.h": "\n".join(cpp_lines) + "\n"},
            )

            # 1. Single-line citations to blank, bare `{`, bare `}`, bare `};` are caught with zero NLP
            for bad_line, expected_ln, expected_tok in (
                ("- See `src/example.h:2`.\n", 2, "bare brace"),
                ("- See `src/example.h:5`.\n", 5, "bare brace"),
                ("- See `src/example.h:7`.\n", 7, "blank line"),
                ("- See `src/example.h:10`.\n", 10, "bare brace"),
                ("- See `src/example.h:12`.\n", 12, "bare brace"),
                ("- See `src/example.h:13`.\n", 13, "bare brace"),
                ("- See `src/example.h:15`.\n", 15, "blank line"),
                ("- See `src/example.h#L15`.\n", 15, "blank line"),
                # Blank line INSIDE an enclosing function still triggers blank_or_brace_line
                ("- Inside `DoWork` (`src/example.h:7`), initializes state.\n", 7, "blank line"),
                # Proposed-fix sentence still catches blank line deterministically
                ("- **Fix:** At `src/example.h:15`, use `GenerateRandomKey()`.\n", 15, "blank line"),
                # Degenerate single-line range (s_ln == e_ln) still catches blank line
                ("- See `src/example.h:15-15`.\n", 15, "blank line"),
                # Blank-line prose cue MUST NOT exempt a bare brace line (not actually blank)
                ("- Line `src/example.h:12` is a blank line.\n", 12, "bare brace"),
                ("- Empty line at `src/example.h:5`.\n", 5, "bare brace"),
                # Negated "non-blank" / "non-empty" / "not a blank" / "no blank" prose MUST NOT exempt blank lines
                ("- Line `src/example.h:15` is a non-blank line.\n", 15, "blank line"),
                ("- Line `src/example.h:7` is a non-empty line.\n", 7, "blank line"),
                ("- Line `src/example.h:15` is not a blank line.\n", 15, "blank line"),
                ("- Line `src/example.h:7` is a non blank line.\n", 7, "blank line"),
                ("- Line `src/example.h:15` isn't a blank line.\n", 15, "blank line"),
                ("- There are no blank lines at `src/example.h:15`.\n", 15, "blank line"),
            ):
                issues = verify_review_citations(bad_line, repo_root=repo, head_sha=head_sha)
                self.assertEqual(len(issues), 1, msg=bad_line)
                self.assertEqual(issues[0].kind, "blank_or_brace_line", msg=bad_line)
                self.assertEqual(issues[0].start_line, expected_ln, msg=bad_line)
                self.assertEqual(issues[0].end_line, expected_ln, msg=bad_line)
                self.assertIn(expected_tok, issues[0].detail, msg=bad_line)
                self.assertTrue(issues[0].cited_snippet, msg=bad_line)

            # Single-line inner `}` inside an enclosing function emits blank_or_brace_line with
            # adjacent body context (not a misleading symbol_mismatch pointing back to the header)
            inner_brace = verify_review_citations(
                "- Inside `DoWork` (`src/example.h:10`), updates `x`.\n",
                repo_root=repo,
                head_sha=head_sha,
            )
            self.assertEqual(len(inner_brace), 1)
            self.assertEqual(inner_brace[0].kind, "blank_or_brace_line")
            self.assertEqual(inner_brace[0].start_line, 10)
            self.assertIn("9:             x += 1;", inner_brace[0].cited_snippet)

            # Multi-line range starting on an inner `}` inside an enclosing function MUST NOT false-positive
            self.assertEqual(
                verify_review_citations(
                    "- Inside `DoWork` (`src/example.h:10-11`), updates `x`.\n",
                    repo_root=repo,
                    head_sha=head_sha,
                ),
                [],
            )

            # Opening `{` or closing `}` of `DoWork` itself with immediately-bound symbol emits symbol_mismatch
            for boundary_line in (
                "- `DoWork` (`src/example.h:5`) initializes state.\n",
                "- `DoWork` (`src/example.h:12`) returns.\n",
            ):
                bound_brace = verify_review_citations(
                    boundary_line,
                    repo_root=repo,
                    head_sha=head_sha,
                )
                self.assertEqual(len(bound_brace), 1, msg=boundary_line)
                self.assertEqual(bound_brace[0].kind, "symbol_mismatch", msg=boundary_line)
                self.assertEqual(bound_brace[0].suggested_lines, (4,), msg=boundary_line)

            # 2. Compact summary and repair report render `blank_or_brace_line` cleanly
            blank_issues = verify_review_citations("- See `src/example.h:15`.\n", repo_root=repo, head_sha=head_sha)
            self.assertEqual(
                format_citation_issues_compact(blank_issues),
                "src/example.h:15(blank_or_brace_line)",
            )
            repair_text = format_citation_mismatches_for_repair(blank_issues)
            self.assertIn("1. [blank_or_brace_line]", repair_text)
            self.assertIn("16: void GenerateRandomKey();", repair_text)

            # 3. Exemptions: multi-line ranges, multi-span lists, explicit blank/empty-line notes,
            #    comment lines, brace-with-comment, refutations, removals
            clean = (
                "- Multi-line range starting on `{` and ending on `}`: `src/example.h:5-12`.\n"
                "- Multi-line range spanning blank line: `src/example.h:6-8`.\n"
                "- Multi-line range spanning struct close: `src/example.h:12-13`.\n"
                "- Multi-span comma list including blank/brace lines: `src/example.h:6,15` and `src/example.h:4-6,7,10,15`.\n"
                "- Line `src/example.h:15` is a blank line.\n"
                "- Whitespace-only empty line at `src/example.h:7`.\n"
                "- Verified 0-hit changed line (`src/example.h:15`) is an empty line.\n"
                "- Verified 0-hit changed lines (`src/example.h:7` and `src/example.h:15`) are blank lines.\n"
                "- Verified 0-hit lines (e.g. `src/example.h:7`, `src/example.h:15`) are comments, blank lines, or signatures.\n"
                "- Verified 0-hit lines `src/example.h:7`, `src/example.h:15` are blank lines.\n"
                "- Blank lines: `src/example.h:7`, `src/example.h:15`.\n"
                "- Verified `src/example.h:7` or `src/example.h:15` is a blank line.\n"
                "- No executable code, only blank lines at `src/example.h:15`.\n"
                "- Blank-line separator at `src/example.h:15`.\n"
                "- Comment line is valid: `src/example.h:11`.\n"
                "- Brace with namespace comment is valid: `src/example.h:14`.\n"
                "- Corrected `GenerateRandomKey` from `src/example.h:15` to `src/example.h:16`.\n"
                "- Audit B mis-cited `src/example.h:5`; real line is `src/example.h:4`.\n"
                "- Removed dead statement at `src/example.h:15`.\n"
                "- Deleted block ending at `src/example.h:12`.\n"
            )
            self.assertEqual(verify_review_citations(clean, repo_root=repo, head_sha=head_sha), [])

            # 4. Blank-line cue isolation, symbol precedence, and multi-span hard-error preservation
            for check_md, exp_raw, exp_kind in (
                # Blank-line cue does NOT bleed across sentence boundary or non-list clause (either direction)
                ("- Line `src/example.h:7` is a blank line; see also `src/example.h:15`.\n", "src/example.h:15", "blank_or_brace_line"),
                ("- Added blank line at `src/example.h:7` and updated logic at `src/example.h:15`.\n", "src/example.h:15", "blank_or_brace_line"),
                ("- Updated logic at `src/example.h:15` and added blank line at `src/example.h:7`.\n", "src/example.h:15", "blank_or_brace_line"),
                ("- Updated logic at `src/example.h:15`, and added blank line at `src/example.h:7`.\n", "src/example.h:15", "blank_or_brace_line"),
                ("- Updated logic at `src/example.h:15`, blank line at `src/example.h:7`.\n", "src/example.h:15", "blank_or_brace_line"),
                ("- Line `src/example.h:7` is a blank line and `src/example.h:15` updates logic.\n", "src/example.h:15", "blank_or_brace_line"),
                ("- (`src/example.h:7` is a blank line), and (`src/example.h:15` is logic).\n", "src/example.h:15", "blank_or_brace_line"),
                ("- Line `src/example.h:7` is a blank line, whereas `src/example.h:15` updates logic.\n", "src/example.h:15", "blank_or_brace_line"),
                ("- `src/example.h:7` (comments, blank lines), `src/example.h:15` updates logic.\n", "src/example.h:15", "blank_or_brace_line"),
                ("- `src/example.h:7` is comments and blank lines, while `src/example.h:15` is logic.\n", "src/example.h:15", "blank_or_brace_line"),
                ("- Verified (`src/example.h:7`) is comments, blank lines, or signatures and `src/example.h:15` is logic.\n", "src/example.h:15", "blank_or_brace_line"),
                # Independent clauses separated only by `and` / `, and` must NOT share blank-line exemptions
                ("- Logic is at `src/example.h:15` and `src/example.h:7` is a blank line.\n", "src/example.h:15", "blank_or_brace_line"),
                ("- Logic is at `src/example.h:15`, and `src/example.h:7` is a blank line.\n", "src/example.h:15", "blank_or_brace_line"),
                ("- Blank line at `src/example.h:7` and `src/example.h:15` updates logic.\n", "src/example.h:15", "blank_or_brace_line"),
                ("- Blank line at `src/example.h:7`, and `src/example.h:15` updates logic.\n", "src/example.h:15", "blank_or_brace_line"),
                # Bound symbol mismatch still takes precedence over blank-line prose note
                ("- `GenerateRandomKey` (`src/example.h:15`) is a blank line.\n", "src/example.h:15", "symbol_mismatch"),
                # Multi-span lists still catch hard errors (out_of_bounds, invalid_range)
                ("- See `src/example.h:6,15,99`.\n", "src/example.h:6,15,99", "out_of_bounds"),
                ("- See `src/example.h:6,15-10`.\n", "src/example.h:6,15-10", "invalid_range"),
            ):
                got = verify_review_citations(check_md, repo_root=repo, head_sha=head_sha)
                self.assertEqual([i.raw_citation for i in got], [exp_raw], msg=check_md)
                self.assertEqual(got[0].kind, exp_kind, msg=check_md)

    def test_immediate_binding_whitelist_and_no_prose_sweeping(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            cpp_lines = [
                "void AlphaFunc() {",  # 1
                "    int local_a = 1;",  # 2
                "    TargetHelper();",  # 3
                "}",  # 4
                "void BetaFunc() {",  # 5
                "    int local_b = 2;",  # 6
                "    OtherHelper();",  # 7
                "}",  # 8
            ]
            head_sha = _init_repo(repo, {"src/demo.cpp": "\n".join(cpp_lines) + "\n"})

            # 1. All whitelisted immediate syntactic bindings catch drifted lines
            for bound_drift, expected_raw in (
                ("- `TargetHelper` (`src/demo.cpp:6`).\n", "src/demo.cpp:6"),
                ("- `TargetHelper` (at `src/demo.cpp:6`).\n", "src/demo.cpp:6"),
                ("- `TargetHelper` (in `src/demo.cpp:6`).\n", "src/demo.cpp:6"),
                ("- `TargetHelper` (see `src/demo.cpp:6`).\n", "src/demo.cpp:6"),
                ("- **`TargetHelper`** (`src/demo.cpp:6`).\n", "src/demo.cpp:6"),
                ("- `TargetHelper` at `src/demo.cpp:6`.\n", "src/demo.cpp:6"),
                ("- `TargetHelper` in `src/demo.cpp:6`.\n", "src/demo.cpp:6"),
                ("- `TargetHelper` is at `src/demo.cpp:6`.\n", "src/demo.cpp:6"),
                ("- `TargetHelper` is actually at `src/demo.cpp:6`.\n", "src/demo.cpp:6"),
                ("- `src/demo.cpp:6` (`TargetHelper`).\n", "src/demo.cpp:6"),
                ("- `src/demo.cpp:6` (in `AlphaFunc`).\n", "src/demo.cpp:6"),
                ("- `src/demo.cpp:6` (inside `AlphaFunc`).\n", "src/demo.cpp:6"),
                ("- `TargetHelper` (`src/demo.cpp:3`, `src/demo.cpp:6`).\n", "src/demo.cpp:6"),
                ("- `TargetHelper` in `AlphaFunc` (`src/demo.cpp:2`).\n", "src/demo.cpp:2"),
                ("- `TargetHelper` inside `AlphaFunc` at `src/demo.cpp:2`.\n", "src/demo.cpp:2"),
            ):
                issues = verify_review_citations(bound_drift, repo_root=repo, head_sha=head_sha)
                self.assertEqual([i.raw_citation for i in issues], [expected_raw], msg=bound_drift)
                self.assertEqual(issues[0].kind, "symbol_mismatch", msg=bound_drift)

            # 2. Citing the Outer function header directly in a 2-hop binding is valid
            self.assertEqual(
                verify_review_citations(
                    "- `TargetHelper` in `AlphaFunc` (`src/demo.cpp:1`).\n",
                    repo_root=repo,
                    head_sha=head_sha,
                ),
                [],
            )

            # 3. Non-whitelisted prose patterns MUST NOT sweep or bind symbols (zero false positives)
            non_bound_prose = (
                # `path:line` for `Sym` is topic/purpose prose, not location binding
                "- Updated `src/demo.cpp:6` for `TargetHelper` compatibility.\n"
                # Across commas, colons, prose words, or table cells
                "- In `src/demo.cpp:6`, `TargetHelper` is discussed.\n"
                "- `src/demo.cpp:6`: `TargetHelper` behavior.\n"
                "- `TargetHelper` return (`src/demo.cpp:6`).\n"
                "- `TargetHelper` is invoked at `src/demo.cpp:6`.\n"
                "| `src/demo.cpp:6` | `TargetHelper` |\n"
                # Prose parenthetical after citation
                "- `src/demo.cpp:6` (`TargetHelper` is called earlier).\n"
                # Prose clause inside parens starting with citation
                "- Uses `TargetHelper` (`src/demo.cpp:6` explains why).\n"
                "- Uses `TargetHelper` (`src/demo.cpp:6` and `src/demo.cpp:7` handle fallback).\n"
                # Separate sentences or comma-and clauses must NOT merge into the previous citation's group
                "- `TargetHelper` (`src/demo.cpp:3`). `src/demo.cpp:6` sets `local_b`.\n"
                "- `TargetHelper` at `src/demo.cpp:3`, and `src/demo.cpp:6` checks `OtherHelper`.\n"
            )
            self.assertEqual(
                verify_review_citations(non_bound_prose, repo_root=repo, head_sha=head_sha),
                [],
            )

            # 4. Pathological long connector inputs must stay linear-time (no ReDoS)
            evil_lines = (
                "- `TargetHelper`" + " *_(" * 500 + "`src/demo.cpp:3`" + " *_" * 500 + "\n"
                "- `TargetHelper`" + " is actually " * 200 + "`src/demo.cpp:3`\n"
                "- `src/demo.cpp:3`" + ", and " * 200 + "`src/demo.cpp:6`\n"
                "- `TargetHelper`, " + " *_" * 500 + "and " + " *_" * 500 + "`OtherHelper` (`src/demo.cpp:3`)\n"
                "- `A::" + "<T>" * 200 + "TargetHelper` (`src/demo.cpp:3`)\n"
                "- `" + ">" * 110 + "::TargetHelper` (`src/demo.cpp:3`)\n"
                "- `" + "<" * 55 + ">" * 55 + "::TargetHelper` (`src/demo.cpp:3`)\n"
            )
            t0 = time.perf_counter()
            verify_review_citations(evil_lines, repo_root=repo, head_sha=head_sha)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self.assertLess(elapsed_ms, 200.0, msg=f"ReDoS regression ({elapsed_ms:.1f}ms)")

    def test_pr93_depends_makefile_and_funcs_mk_drift_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            makefile_lines = ["# depends makefile"] * 190
            makefile_lines[181] = "meta_depends = Makefile config.guess config.sub funcs.mk"

            funcs_lines = ["# depends funcs"] * 100
            funcs_lines[64] = "define int_get_build_recipe_hash"
            funcs_lines[66] = "$(eval $(1)_all_file_checksums:=$(shell sha256sum $(meta_depends)))"
            funcs_lines[74] = "endef"

            head_sha = _init_repo(
                repo,
                {
                    "depends/Makefile": "\n".join(makefile_lines) + "\n",
                    "depends/funcs.mk": "\n".join(funcs_lines) + "\n",
                },
            )

            clean = (
                "- Build recipe hashing includes `meta_depends` (`depends/Makefile:182`) "
                "and `int_get_build_recipe_hash` (`depends/funcs.mk:65`).\n"
            )
            self.assertEqual(verify_review_citations(clean, repo_root=repo, head_sha=head_sha), [])

            drifted = (
                "- Build recipe hashing includes `meta_depends` (`depends/Makefile:160`) "
                "and `int_get_build_recipe_hash` at `depends/funcs.mk:40`.\n"
            )
            issues = verify_review_citations(drifted, repo_root=repo, head_sha=head_sha)
            by_raw = {i.raw_citation: i for i in issues}
            self.assertEqual(set(by_raw.keys()), {"depends/Makefile:160", "depends/funcs.mk:40"})
            self.assertEqual(by_raw["depends/Makefile:160"].kind, "symbol_mismatch")
            self.assertIn(182, by_raw["depends/Makefile:160"].suggested_lines)
            self.assertEqual(by_raw["depends/funcs.mk:40"].kind, "symbol_mismatch")
            self.assertIn(65, by_raw["depends/funcs.mk:40"].suggested_lines)

    def test_pr124_comma_list_qualified_names_and_all_9_zero_fp_cases(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"

            # Model src/psbt.h with PSBTInput::Serialize at L360 (body L371), Merge at L327,
            # and Taproot/MuSig2 switch cases at L794, L867, L885.
            psbt_h = ["// pad"] * 920
            psbt_h[280] = "class PSBTInput"
            psbt_h[281] = "{"
            psbt_h[282] = "public:"
            psbt_h[309] = "    XOnlyPubKey m_tap_internal_key;"
            psbt_h[326] = "    void Merge(const PSBTInput& input);"
            psbt_h[358] = "    template <typename Stream>"
            psbt_h[359] = "    inline void Serialize(Stream& s) const {"
            psbt_h[370] = "        if (final_script_sig.empty() && final_script_witness.empty()) {"
            psbt_h[373] = "            SerializeToVector(s, CompactSizeWriter(PSBT_IN_PARTIAL_SIG));"
            psbt_h[380] = "        }"
            psbt_h[381] = "    }"
            psbt_h[793] = "                case PSBT_IN_TAP_SCRIPT_SIG:"
            psbt_h[794] = "                {"
            psbt_h[809] = "                    break;"
            psbt_h[810] = "                }"
            psbt_h[866] = "                case PSBT_IN_MUSIG2_PUB_NONCE:"
            psbt_h[867] = "                {"
            psbt_h[882] = "                    break;"
            psbt_h[883] = "                }"
            psbt_h[884] = "                case PSBT_IN_MUSIG2_PARTIAL_SIG:"
            psbt_h[885] = "                {"
            psbt_h[898] = "                    break;"
            psbt_h[899] = "                }"
            psbt_h[918] = "};"

            # Synthetic header where PSBTInput is only forward-declared elsewhere (NOT enclosing Serialize)
            psbt_split_h = [
                "class PSBTInput;",  # 1
                "template <typename Stream>",  # 2
                "inline void Serialize(Stream& s) const {",  # 3
                "    if (final_script_sig.empty()) {",  # 4
                "        return;",  # 5
                "    }",  # 6
                "}",  # 7
            ]

            psbt_cpp = ["// pad"] * 210
            psbt_cpp[160] = "bool PartiallySignedTransaction::AddInput(const PSBTInput& psbtin)"
            psbt_cpp[161] = "{"
            psbt_cpp[168] = "    if (std::find_if(inputs.begin(), inputs.end(), [psbtin](const PSBTInput& psbt) {"
            psbt_cpp[170] = "            return psbt.prev_txid == psbtin.prev_txid && psbt.prev_out == psbtin.prev_out;"
            psbt_cpp[173] = "        }) != inputs.end()) {"
            psbt_cpp[174] = "        return false;"
            psbt_cpp[176] = "    if (GetVersion() < 2) {"
            psbt_cpp[178] = "        inputs.push_back(psbtin);"
            psbt_cpp[182] = "        return true;"
            psbt_cpp[183] = "    }"
            psbt_cpp[185] = "    // Check inputs modifiable flag"
            psbt_cpp[186] = "    if (!m_tx_modifiable.has_value() || !m_tx_modifiable->test(0)) {"
            psbt_cpp[187] = "        return false;"
            psbt_cpp[195] = "}"

            rpc_psbt = ["# pad"] * 1810
            rpc_psbt[399] = "    def test_combinepsbt_proprietary(self):"
            rpc_psbt[409] = '        assert_equal(decoded["outputs"][0]["proprietary"], ['
            rpc_psbt[411] = '            proprietary_entry(key=output_key_b, value=b"\\xff", identifier=b"out", subtype=6),'
            rpc_psbt[412] = "        ])"
            rpc_psbt[1768] = "        psbt = PSBT()"
            rpc_psbt[1769] = "        psbt.g = PSBTMap({PSBT_GLOBAL_UNSIGNED_TX: tx.serialize()})"
            rpc_psbt[1770] = "        psbt.i = [PSBTMap({bytes([PSBT_IN_WITNESS_UTXO]): acs_prevout.serialize()})]"
            rpc_psbt[1771] = "        psbt.o = [PSBTMap()]"
            rpc_psbt[1791] = '        descriptor = descsum_create(f"wpkh({key})")'
            rpc_psbt[1792] = "        utxo = self.create_outpoints(self.nodes[0], outputs=[{address: 1}])[0]"
            rpc_psbt[1793] = "        self.sync_all()"

            head_sha = _init_repo(
                repo,
                {
                    "src/psbt.h": "\n".join(psbt_h) + "\n",
                    "src/psbt_split.h": "\n".join(psbt_split_h) + "\n",
                    "src/psbt.cpp": "\n".join(psbt_cpp) + "\n",
                    "test/functional/rpc_psbt.py": "\n".join(rpc_psbt) + "\n",
                },
            )

            # All 9 PR #124 cases MUST produce ZERO false positives
            pr124_clean = (
                "- Taproot/MuSig2 input fields (`PSBT_IN_TAP_SCRIPT_SIG` at `src/psbt.h:794`, "
                "`PSBT_IN_MUSIG2_PUB_NONCE` at `src/psbt.h:867`, `PSBT_IN_MUSIG2_PARTIAL_SIG` at `src/psbt.h:885`) "
                "validate key lengths.\n"
                "- In `PSBTInput::Serialize` (`src/psbt.h:371`), omits non-final fields when finalized.\n"
                "- `PSBTInput::Serialize()` (`src/psbt.h:371`) guards `PSBT_IN_PARTIAL_SIG`.\n"
                "- `PSBTInput::Serialize` (`src/psbt_split.h:4`) works even when `PSBTInput` is only forward-declared.\n"
                "- `PartiallySignedTransaction::AddInput` rejects duplicate outpoints (`src/psbt.cpp:169-175`), "
                "handles v0/v2 paths (`src/psbt.cpp:177-188`), and exits early on v0 (`src/psbt.cpp:183-186`) "
                "before checking `m_tx_modifiable`.\n"
                "- `PartiallySignedTransaction::AddInput` (`src/psbt.cpp:169-175`) checks `prev_txid`.\n"
                "- Existing `PSBTMap` tests (`test/functional/rpc_psbt.py:1770-1772`/`test/functional/rpc_psbt.py:1792-1794`) "
                "exercise `finalizepsbt` and `descriptorprocesspsbt`.\n"
                "- Proprietary output assertion (`test/functional/rpc_psbt.py:412-413`) verifies `PSBT_OUT_PROPRIETARY`.\n"
            )
            self.assertEqual(verify_review_citations(pr124_clean, repo_root=repo, head_sha=head_sha), [])

            # Genuine drifts inside the PR #124 comma list or qualified Class::Method MUST still be caught
            pr124_drift = (
                "- Taproot/MuSig2 (`PSBT_IN_TAP_SCRIPT_SIG` at `src/psbt.h:794`, "
                "`PSBT_IN_MUSIG2_PUB_NONCE` at `src/psbt.h:810`, `PSBT_IN_MUSIG2_PARTIAL_SIG` at `src/psbt.h:885`).\n"
                "- `PSBTInput::Serialize` (`src/psbt.h:310`) omits non-final fields.\n"
                "- `PSBTInput::Serialize` (`src/psbt.h:327`) omits non-final fields.\n"
            )
            drift_issues = verify_review_citations(pr124_drift, repo_root=repo, head_sha=head_sha)
            by_raw = {i.raw_citation: i for i in drift_issues}
            self.assertEqual(set(by_raw.keys()), {"src/psbt.h:810", "src/psbt.h:310", "src/psbt.h:327"})
            self.assertIn(867, by_raw["src/psbt.h:810"].suggested_lines)
            self.assertIn(360, by_raw["src/psbt.h:310"].suggested_lines)
            self.assertIn(360, by_raw["src/psbt.h:327"].suggested_lines)

            # Compound symbol lists, trailing right-paren bindings, inner-brace ranges, and nested
            # template qualifiers must produce ZERO false positives when citations are accurate
            pr124_advanced_clean = (
                "- `PartiallySignedTransaction::AddInput` (`src/psbt.cpp:184-188`) transitions to v2 checks.\n"
                "- Updated `src/psbt.cpp:169-175` and `src/psbt.cpp:187` (`m_tx_modifiable`).\n"
                "- `PSBT_IN_TAP_SCRIPT_SIG` at `src/psbt.h:794` and `src/psbt.h:867` (`PSBT_IN_MUSIG2_PUB_NONCE`).\n"
                "- (`src/psbt.h:794`, `src/psbt.h:867` (`PSBT_IN_MUSIG2_PUB_NONCE`)).\n"
                "- `PSBT_IN_TAP_SCRIPT_SIG` and `PSBT_IN_MUSIG2_PUB_NONCE` (`src/psbt.h:794`, `src/psbt.h:867`).\n"
                "- `PSBT_IN_TAP_SCRIPT_SIG` / `PSBT_IN_MUSIG2_PUB_NONCE` (`src/psbt.h:794`/`src/psbt.h:867`).\n"
                "- `PSBT_IN_TAP_SCRIPT_SIG`, `PSBT_IN_MUSIG2_PUB_NONCE`, and `PSBT_IN_MUSIG2_PARTIAL_SIG` "
                "(`src/psbt.h:794`, `src/psbt.h:867`, `src/psbt.h:885`).\n"
                "- `PSBT_IN_TAP_SCRIPT_SIG` or `PSBT_IN_MUSIG2_PUB_NONCE` at `src/psbt.h:794`.\n"
                "- `PSBT_IN_TAP_SCRIPT_SIG` and `PSBT_IN_MUSIG2_PUB_NONCE` in `PSBTInput` "
                "(`src/psbt.h:794`, `src/psbt.h:867`).\n"
                "- `finalizepsbt` / `create_outpoints` "
                "(`test/functional/rpc_psbt.py:1770-1772`/`test/functional/rpc_psbt.py:1792-1794`).\n"
                "- `std::vector<std::pair<PSBTInput, int>>::Serialize` (`src/psbt.h:371`) checks scripts.\n"
                "- `std::move` (`src/psbt.h:310`) is not falsely anchored.\n"
            )
            self.assertEqual(
                verify_review_citations(pr124_advanced_clean, repo_root=repo, head_sha=head_sha),
                [],
            )

            # Nested template qualifiers must NOT leak `PSBTInput` to mask `Serialize` drift on L327,
            # compound lists and trailing right-paren bindings must still catch genuine drifts,
            # and single-line inner `}` inside AddInput emits `blank_or_brace_line`
            pr124_advanced_drift = (
                "- `std::vector<PSBTInput>::Serialize` (`src/psbt.h:327`) omits fields.\n"
                "- `OuterContainer<Inner<PSBTInput>>::Serialize` (`src/psbt.h:327`) omits fields.\n"
                "- Updated `src/psbt.cpp:169-175` and `src/psbt.cpp:186` (`m_tx_modifiable`).\n"
                "- `PSBT_IN_TAP_SCRIPT_SIG` and `PSBT_IN_MUSIG2_PUB_NONCE` (`src/psbt.h:794`, `src/psbt.h:810`).\n"
                "- `PartiallySignedTransaction::AddInput` (`src/psbt.cpp:184`) exits v0.\n"
            )
            adv_issues = verify_review_citations(pr124_advanced_drift, repo_root=repo, head_sha=head_sha)
            adv_by_raw = {i.raw_citation: i for i in adv_issues}
            self.assertEqual(
                set(adv_by_raw.keys()),
                {"src/psbt.h:327", "src/psbt.cpp:186", "src/psbt.h:810", "src/psbt.cpp:184"},
            )
            self.assertEqual(adv_by_raw["src/psbt.h:327"].kind, "symbol_mismatch")
            self.assertIn(360, adv_by_raw["src/psbt.h:327"].suggested_lines)
            self.assertEqual(adv_by_raw["src/psbt.cpp:186"].kind, "symbol_mismatch")
            self.assertIn(187, adv_by_raw["src/psbt.cpp:186"].suggested_lines)
            self.assertEqual(adv_by_raw["src/psbt.h:810"].kind, "symbol_mismatch")
            self.assertEqual(adv_by_raw["src/psbt.cpp:184"].kind, "blank_or_brace_line")

    def test_qualified_member_variants_digits_lowercase_allcaps_and_operator(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            hdr = [
                "class PSBTInput",  # 1
                "{",  # 2
                "public:",  # 3
                "    enum class ResultType { VALID, INVALID };",  # 4
                "    bool operator()(const PSBTInput& other) const;",  # 5
                "    void Serialize2(int mode) {",  # 6
                "        int a = mode;",  # 7
                "    }",  # 8
                "    void deserialize(int mode) {",  # 9
                "        int b = mode;",  # 10
                "    }",  # 11
                "    void Merge(const PSBTInput& other) {",  # 12
                "        int c = 0;",  # 13
                "    }",  # 14
                "};",  # 15
            ]
            head_sha = _init_repo(repo, {"src/qual.h": "\n".join(hdr) + "\n"})

            clean = (
                "- `PSBTInput::Serialize2` (`src/qual.h:7`) assigns `a`.\n"
                "- `PSBTInput::deserialize` (`src/qual.h:10`) assigns `b`.\n"
                "- `PSBTInput::ResultType::VALID` (`src/qual.h:4`) defines enum.\n"
                "- `PSBTInput::operator()` (`src/qual.h:5`) compares inputs.\n"
            )
            self.assertEqual(verify_review_citations(clean, repo_root=repo, head_sha=head_sha), [])

            # Drifting onto `Merge(const PSBTInput& other)` MUST NOT be masked by the `PSBTInput` qualifier
            for md, exp_raw, exp_line in (
                ("- `PSBTInput::Serialize2` (`src/qual.h:12`) assigns `a`.\n", "src/qual.h:12", 6),
                ("- `PSBTInput::deserialize` (`src/qual.h:13`) assigns `b`.\n", "src/qual.h:13", 9),
                ("- `PSBTInput::ResultType::VALID` (`src/qual.h:12`) defines enum.\n", "src/qual.h:12", 4),
            ):
                one = verify_review_citations(md, repo_root=repo, head_sha=head_sha)
                self.assertEqual([i.raw_citation for i in one], [exp_raw], msg=md)
                self.assertEqual(one[0].kind, "symbol_mismatch", msg=md)
                self.assertIn(exp_line, one[0].suggested_lines, msg=md)

    def test_pr122_multispans_blank_line_notes_and_branch_state_labels(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"

            net_proc = ["// pad"] * 870
            net_proc[861] = ""  # 862 (blank line)
            net_proc[862] = "// comment"

            txdl = ["// pad"] * 505
            txdl[493] = "// 0-hit comment"
            txdl[498] = ""  # 499 (blank line)

            txo = ["// pad"] * 320
            txo[174] = "// signature comment"
            txo[272] = ""  # 273 (blank line inside 6-span coverage list)
            txo[277] = "void TxOrphanageImpl::EraseForPeer(NodeId peer, bool handover_reconsider)"
            txo[278] = "{"
            txo[279] = "    if (handover_reconsider) {"  # 280
            txo[284] = "        bool m_reconsider = true;"  # 285
            txo[285] = "        int max_orphans = 0;"  # 286
            txo[286] = "        auto m_state = Mode::NONE;"  # 287
            txo[287] = "        m_reconsiderable_wtxids.erase(wtxid);"  # 288 (true-branch body)
            txo[288] = ""  # 289 (blank line inside function)
            txo[289] = "    } else {"  # 290
            txo[290] = "        m_reconsiderable_wtxids.erase(wtxid);"  # 291 (false-branch body)
            txo[291] = "    }"  # 292
            txo[292] = "    ProcessHandover(wtxid);"  # 293
            txo[293] = "    if (tx_opts.allow_reconsider && pwallet_ptr->m_signal_rbf && m_opt_val.has_value()) {"  # 294
            txo[294] = "        ApplyOptPolicy();"  # 295
            txo[295] = "    }"  # 296
            txo[296] = "}"  # 297
            txo[308] = "void TxOrphanageImpl::OtherMethod()"
            txo[309] = "{"
            txo[310] = "    int unrelated = 1;"  # 311
            txo[311] = "}"

            py_test = ["# pad"] * 25
            py_test[9] = "def run_branch_case(use_rbf=False, rbf_opt=None):"  # 10
            py_test[10] = "    if use_rbf:"  # 11
            py_test[11] = "        send_tx(1)"  # 12
            py_test[12] = "    else:"  # 13
            py_test[13] = "        send_tx(2)"  # 14
            py_test[14] = "    if rbf_opt is None:"  # 15
            py_test[15] = "        send_tx(3)"  # 16

            head_sha = _init_repo(
                repo,
                {
                    "src/net_processing.cpp": "\n".join(net_proc) + "\n",
                    "src/node/txdownloadman_impl.cpp": "\n".join(txdl) + "\n",
                    "src/node/txorphanage.cpp": "\n".join(txo) + "\n",
                    "test/functional/p2p_orphan.py": "\n".join(py_test) + "\n",
                },
            )

            # 1. Exact PR #122 regressions + all 6 standalone unspaced branch/parameter-state labels
            clean = (
                "- Verified all 0-hit changed lines reported by fuzz coverage "
                "(src/net_processing.cpp:862-866, src/node/txdownloadman_impl.cpp:494-496,499, "
                "src/node/txorphanage.cpp:175-177,179,241,273,275-277) are comments, blank lines, "
                "or declarations/signatures; all executable changed lines were covered.\n"
                "- Verified all 0-hit changed lines reported by fuzz coverage "
                "(src/net_processing.cpp:862, src/node/txorphanage.cpp:175-177,273) are comments, "
                "blank lines, or declarations/signatures; all executable changed lines were covered.\n"
                "- Verified 0-hit changed lines (e.g. `src/net_processing.cpp:862`, `src/node/txdownloadman_impl.cpp:499`, "
                "or `src/node/txorphanage.cpp:273`) are comments, blank lines, or signatures.\n"
                "- Verified 0-hit changed lines `src/net_processing.cpp:862`, `src/node/txdownloadman_impl.cpp:499`, "
                "and `src/node/txorphanage.cpp:273` are blank lines.\n"
                "- Blank lines at `src/net_processing.cpp:862`, `src/node/txdownloadman_impl.cpp:499`, "
                "and `src/node/txorphanage.cpp:273`.\n"
                "- Splitting `m_reconsiderable_wtxids.erase(wtxid)` between the `handover_reconsider=true` "
                "(src/node/txorphanage.cpp:288) and `handover_reconsider=false` "
                "(src/node/txorphanage.cpp:291) branches preserves parity.\n"
                "- Splitting `m_reconsiderable_wtxids.erase(wtxid)` between the `handover_reconsider=true` "
                "(`src/node/txorphanage.cpp:288`) and `handover_reconsider=false` "
                "(`src/node/txorphanage.cpp:291`) branches preserves parity.\n"
                "- Handles `use_rbf=True` (`test/functional/p2p_orphan.py:12`), "
                "`use_rbf=False` (`test/functional/p2p_orphan.py:14`), "
                "and `rbf_opt=None` (`test/functional/p2p_orphan.py:16`).\n"
                "- Handles `pwallet_ptr=nullptr` (`src/node/txorphanage.cpp:291`) fallback.\n"
                "- Handles `tx_opts.allow_reconsider=true` (`src/node/txorphanage.cpp:295`), "
                "`pwallet_ptr->m_signal_rbf=false` (`src/node/txorphanage.cpp:295`), "
                "`m_opt_val=std::nullopt` (`src/node/txorphanage.cpp:295`), "
                "`handover_reconsider=true/false` (`src/node/txorphanage.cpp:288`), "
                "`handover_reconsider=true|false` (`src/node/txorphanage.cpp:291`), "
                "and `handover_reconsider=true, allow_reconsider=false` (`src/node/txorphanage.cpp:295`).\n"
                "- Branch body `src/node/txorphanage.cpp:288` (`handover_reconsider=true`) erases wtxid.\n"
                "- `handover_reconsider=true` in `EraseForPeer` (`src/node/txorphanage.cpp:288`) erases wtxid.\n"
            )
            self.assertEqual(verify_review_citations(clean, repo_root=repo, head_sha=head_sha), [])

            # 2. Real code expressions, spaced assignments, comparisons, calls, plain idents,
            #    numeric/allcaps RHS, outer-scope drift, blank lines, and OOB MUST STILL be caught
            for bad_md, exp_raw, exp_kind, exp_suggested in (
                # Spaced assignment is real code, NOT a prose state label
                ("- Sets `m_reconsider = true` (`src/node/txorphanage.cpp:291`).\n", "src/node/txorphanage.cpp:291", "symbol_mismatch", 285),
                # Semicolon-terminated statement is real code
                ("- Sets `m_reconsider=true;` (`src/node/txorphanage.cpp:291`).\n", "src/node/txorphanage.cpp:291", "symbol_mismatch", 285),
                # Equality comparison (spaced or unspaced) is real code
                ("- Checks `handover_reconsider == true` (`src/node/txorphanage.cpp:288`).\n", "src/node/txorphanage.cpp:288", "symbol_mismatch", 280),
                ("- Checks `handover_reconsider==true` (`src/node/txorphanage.cpp:288`).\n", "src/node/txorphanage.cpp:288", "symbol_mismatch", 280),
                # Call with keyword/bool arg is real code
                ("- Calls `ProcessHandover(handover_reconsider=true)` (`src/node/txorphanage.cpp:288`).\n", "src/node/txorphanage.cpp:288", "symbol_mismatch", 293),
                # Plain identifier without `=true`/`=false` still verifies
                ("- Checks `handover_reconsider` (`src/node/txorphanage.cpp:288`).\n", "src/node/txorphanage.cpp:288", "symbol_mismatch", 280),
                # Numeric RHS and case-sensitive uppercase enum/macro RHS still verify
                ("- Sets `max_orphans=0` (`src/node/txorphanage.cpp:288`).\n", "src/node/txorphanage.cpp:288", "symbol_mismatch", 286),
                ("- Sets `m_state=NONE` (`src/node/txorphanage.cpp:288`).\n", "src/node/txorphanage.cpp:288", "symbol_mismatch", 287),
                ("- Checks `handover_reconsider=TRUE` (`src/node/txorphanage.cpp:288`).\n", "src/node/txorphanage.cpp:288", "symbol_mismatch", 280),
                # Spaced/semicolon/comparison/trailing-comma member and optional expressions still verify
                ("- Sets `tx_opts.allow_reconsider = true` (`src/node/txorphanage.cpp:288`).\n", "src/node/txorphanage.cpp:288", "symbol_mismatch", 294),
                ("- Sets `tx_opts.allow_reconsider=true;` (`src/node/txorphanage.cpp:288`).\n", "src/node/txorphanage.cpp:288", "symbol_mismatch", 294),
                ("- Checks `tx_opts.allow_reconsider==true` (`src/node/txorphanage.cpp:288`).\n", "src/node/txorphanage.cpp:288", "symbol_mismatch", 294),
                ("- Sets `m_opt_val = std::nullopt` (`src/node/txorphanage.cpp:288`).\n", "src/node/txorphanage.cpp:288", "symbol_mismatch", 294),
                ("- Checks `!handover_reconsider` (`src/node/txorphanage.cpp:288`).\n", "src/node/txorphanage.cpp:288", "symbol_mismatch", 280),
                ("- Passes `handover_reconsider=true,` (`src/node/txorphanage.cpp:288`).\n", "src/node/txorphanage.cpp:288", "symbol_mismatch", 280),
                # Cross-file independent clauses must NOT share blank-line exemptions across `, and`
                ("- Logic at `src/net_processing.cpp:862`, and `src/node/txdownloadman_impl.cpp:499` and `src/node/txorphanage.cpp:273` are blank lines.\n", "src/net_processing.cpp:862", "blank_or_brace_line", None),
                ("- Logic at `src/net_processing.cpp:862` and `src/node/txdownloadman_impl.cpp:499` is a blank line.\n", "src/net_processing.cpp:862", "blank_or_brace_line", None),
                # 2-hop outer enclosing function still verifies when citation drifts outside it
                ("- `handover_reconsider=true` in `EraseForPeer` (`src/node/txorphanage.cpp:311`).\n", "src/node/txorphanage.cpp:311", "symbol_mismatch", 278),
                # Blank line and OOB after a state label are still caught deterministically
                ("- The `handover_reconsider=true` (`src/node/txorphanage.cpp:289`) branch.\n", "src/node/txorphanage.cpp:289", "blank_or_brace_line", None),
                ("- The `handover_reconsider=true` (`src/node/txorphanage.cpp:999`) branch.\n", "src/node/txorphanage.cpp:999", "out_of_bounds", None),
            ):
                got = verify_review_citations(bad_md, repo_root=repo, head_sha=head_sha)
                self.assertEqual([i.raw_citation for i in got], [exp_raw], msg=bad_md)
                self.assertEqual(got[0].kind, exp_kind, msg=bad_md)
                if exp_suggested is not None:
                    self.assertIn(exp_suggested, got[0].suggested_lines, msg=bad_md)

            # 3. ReDoS guard on blank-line list/gap/negation and branch-state regexes
            evil_pr122 = (
                "- `src/node/txorphanage.cpp:288`" + "," + " *_` " * 400 + "`src/node/txorphanage.cpp:291`\n"
                "- `" + "a." * 55 + "x=true!` (`src/node/txorphanage.cpp:288`)\n"
                "- `" + "a=true," * 15 + "x=bad` (`src/node/txorphanage.cpp:288`)\n"
                "- " + "not " * 300 + "blank line at `src/node/txorphanage.cpp:289`\n"
                "- `src/node/txorphanage.cpp:288` " + ", and " * 300 + "blank line at `src/node/txorphanage.cpp:289`\n"
            )
            t0 = time.perf_counter()
            verify_review_citations(evil_pr122, repo_root=repo, head_sha=head_sha)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self.assertLess(elapsed_ms, 200.0, msg=f"ReDoS regression ({elapsed_ms:.1f}ms)")


if __name__ == "__main__":
    unittest.main()
