# StartOS Package Changelog

All notable changes to the `bitcoin-review-bot` StartOS (`.s9pk`) package are documented here.
Versioning follows StartOS Extended Versioning (`<bot_version>:<pkg_rev>`).

## 0.4.0:2

- Hardened leaked tool-call markup guard in `providers/base.py` (following PR #67): broadened detection/stripping to cover DeepSeek native `<｜tool▁calls▁begin｜>`/`<｜tool▁call▁begin｜>`/`<｜tool▁sep｜>` special tokens, `<tool_calls>`, `<function_call>`, and bare `<invoke name=...>`/`<parameter name=...>` tags, and triggered the bounded no-tools retry whenever leaked markup leaves only a short tool-intent preamble without Markdown review headings.

## 0.4.0:1

- Added **Actions → Re-Review Target PR** (`re-review-pr`) StartOS action (and `queue-rereview` / `sync-upstream --rereview-pr` CLI support) to enqueue any specific open pull request on `target_repo` for immediate Priority-0 re-review on the next sync cycle—with toggles for dynamic verification and collapsing previous bot review comments, while leaving PR labels untouched.
- Routed bot-opened upstream PRs labeled `needs-audit` as Tier 2 (`bot-re-audit`) with dynamic verification and prior-comment collapsing enabled.

## 0.4.0:0

- Added **Phase 3 Deep Dynamic Assurance** integration with `bitcoin-audit-worker` (`>=0.1.0:0` rolling compatibility preserved via `suites_available` negotiation and `400 supported_suites` cache/retry fallback):
  - Added `<mutation_testing>` (`max_mutation_bytes = 12000`) and `<fuzz_coverage>` (`max_coverage_bytes = 8000`) formatters, XML boundary escaping, and updated all 6 audit/judge/test-auditor prompts to verify surviving mutants (filtering equivalent mutants) and 0-hit changed lines.
  - Extended `format_dynamic_verification` (`max_dynamic_bytes = 20000`) for `tsan_verify`, `nowallet_compile`, `gcc_compile`, `clang_tidy`, `valgrind_fuzz`, and `fuzz_smoke` `nondeterminism_ok` + `minimized_reproducer`, enforcing hard-gating vs advisory (`mutation_test`, `fuzz_coverage`, `clang_tidy`) semantics on `all_passed`.
  - Updated the Strict Skip Matrix (`select_dynamic_suites`) for all 13 suites, wired `Test & Harness Auditor` to run on `<mutation_testing>` / `<fuzz_coverage>` findings as well as test-file edits, and wired `nowallet_compile` + `gcc_compile` into the Draft PR compile gate.
  - Bundled Phase 2 live-run fixes: nested subsystem test/fuzz regexes (`src/<subsys>/test/...`, PR #65) in `pipeline.py` and `direct_sync.py`, and DeepSeek final-round leaked DSML/tool-call XML detector/stripper with 1 bounded retry (`providers/base.py`, PR #66).
  - Updated `workerDynamicTimeoutS` default to `3600` seconds and emitted Phase 3 `dynamic_suites` + byte caps in `configBuilder.ts`.

## 0.3.0:0

- Added **Mode B (Zero-Compromise Dynamic Verification & Fuzzing)** integration with `bitcoin-audit-worker` (`>=0.2.0:0`, backwards-compatible with `0.1.0:x` via `404`/`503` handling):
  - Implemented the Strict Skip Matrix (`select_dynamic_suites`) so suites are skipped only when mathematically unaffected (e.g., pure docs/translations), running 100% CTest (`ctest_all`), `5×` modified unit suites (`unit_stress`), all 308 functional+extended tests (`functional_all`), `10×` modified functional scripts (`flake_stress`), and parallel libFuzzer (`fuzz_smoke`).
  - Added the **Deterministic Anti-Faulty-PR Gate**: any build, sanitizer, test, fuzz failure, or timeout (`status == "timed_out"`) deterministically forces `help_wanted = true` and prepends `> ❌ Dynamic Verification Failed:`, while worker outages fail open with `> ⚠️ Dynamic Verification Unavailable:`.
  - Added the shared **Draft PR Compile Gate** (`_resolve_and_compile_check` with strict 1 MB patch refusal and 1 bounded `compile_feedback` retry in `conflict_resolver.py`) before spending AI audit tokens or pushing branches.
  - Enforced the P1/P2 vs P3 trust gate so dynamic verification runs only on P1 upstream merges and P2 `trusted_authors` / `trusted_author_associations` (never untrusted P3 `needs-audit` PRs).
  - Exposed **Dynamic Sanitizer & Fuzz Verification** (`workerDynamicEnabled`, default `true`) and **Dynamic Verification Timeout (seconds)** (`workerDynamicTimeoutS`, default `2400`) in **Configure Pipeline & Sync**.

## 0.2.0:6

- Improved audit review readability in `SYNTHESIZER_PROMPT` and `PRE_MERGE_SYNTHESIZER_PROMPT`: added a compact 2-line **Top Verdict Callout** (`Risk`, `Triage`, headline findings), folded clean/unaffected categories into a single summary line instead of empty `None.` headings, and collapsed **Cross-Audit Reconciliation** into a `<details>` block while keeping **Key Lines to Double-Check** visible.
- Polished the Draft PR conflict banner (`_format_conflict_pr_body_note`): added `N of M commits auto-resolved` scope and accurate `scoped` vs `hunk-only` wording, grouped resolver summary bullets by commit SHA, and wrapped `git range-diff` inside a dynamic backtick fence without injecting inline backticks around URLs inside diff lines.

## 0.2.0:5

- Fixed a bug where `agy_cli` and `deepseek_api` ran `sanitize_markdown()` on raw JSON responses from `Conflict Resolver`, wrapping GitHub PR URLs inside C++ comments (such as `https://github.com/google/oss-fuzz/pull/16707` in `#35911`) in backticks and breaking exact `old_text` matching. Raw JSON conflict-resolver calls now use `StageRequest.mode = "resolve"` and bypass Markdown sanitization (while PR bodies, review comments, and tracking issues remain fully neutralized).
- Added a safe unique line-trimmed matching fallback and concise first-line diagnostics in `apply_extra_edits()`.

## 0.2.0:4

- Extended `conflict_resolver.py` with bounded same-file `"extra_edits"` (`<= 2` edits per commit, `<= 40` lines each, strict exact-unique match inside already-conflicted non-protected files only, `max_rounds = 3`) so code-move conflicts that silently carry unmerged blocks outside conflict markers resolve cleanly into audited Draft PRs.
- Added `pending_conflicts` auto-retry reconciliation in `direct_sync.py` (coordinated with the auto-dropper via a single `prev_target_base_sha` snapshot): skipped/bailed-out conflicts record their conflicted files and are automatically retried whenever `target_base` advances on those files.
- Added a single rolling GitHub tracking issue (`[Sync] Upstream merges awaiting manual rebase`, tagged `<!-- review-bot-conflict-tracker -->`) created on first bail-out, updated in-place with neutralized titles/reasons, and auto-closed once all blocked commits are resolved or mirrored.

## 0.2.0:3

- Added **Hunk-Only AI Conflict Resolution** (`conflict_resolver.py`): when an incoming upstream `bitcoin/bitcoin:master` merge fails clean cherry-pick onto `target_base`, the bot extracts `diff3` conflict hunks, checks guardrails (text-only `UU` conflicts, max files/hunks, protected consensus/script/validation paths), asks the configured AI backend (`conflict_resolver = "agy_cli"`) to resolve only the conflict spans, verifies clean splicing, runs the full Phase 1 audit with `<conflict_resolution>` context, and opens a **Draft PR** with a collapsible `git range-diff` banner.
- Added **Auto-Dropper reconciliation**: whenever `target_base` advances and touches any resolved conflict file on an open auto-resolved Draft PR (and no manual human commits were pushed on top), the bot retries a pure deterministic cherry-pick, runs a fresh Phase 1 audit, force-pushes pristine upstream commits, collapses the old review comment, posts the fresh review with a drop banner, and promotes the Draft PR to Ready for Review.
- Exposed **Auto-Resolve Cherry-Pick Conflicts** (default ON), **Conflict Resolver Backend** (default `agy_cli`), **Max Files**, **Max Hunks**, and **Protected Paths** in **Configure Pipeline & Sync**.

## 0.2.0:2

- Tightened `Test & Harness Auditor` prompts (`TEST_HARNESS_SYSTEM_PROMPT` and `PRE_MERGE_TEST_HARNESS_SYSTEM_PROMPT`) to stay strictly scoped to modified test files and test helpers (targeting 2–5 tool calls total) and added dedicated `test_soft_timeout_s = 180.0` / `test_hard_timeout_s = 240.0` timeouts.
- Added a one-line `audit_worker` summary (`prod fn(s)`, `candidate test(s)`, `historical bug(s)`, and elapsed latency) inside the collapsed **Token Usage & Review Stats** `<details>` block on every audited PR.

## 0.2.0:1

- Allowed `repository.help_wanted_label = ""` to disable attaching the `help wanted` GitHub label on flagged reviews (mirroring `reviewed_label`).
- Added **Help Wanted Label (blank to disable)** to **Configure Pipeline & Sync**, defaulting to blank (disabled) while preserving `Triage:` verdicts in the review comment body.

## 0.2.0:0

- Integrated required StartOS companion dependency `bitcoin-audit-worker` (`>=0.1.0:0`) over the internal StartOS bridge with read-only `/run/audit-worker/credentials.json` mounting, fail-closed protection by default (`workerFailOpen = false`), and configurable request timeout (`workerTimeoutS = 120s`).
- Added **Test & Harness Auditor** configuration (`testAuditor`, default `agy_cli`; `testMaxRounds`, default `8`) in **Configure Pipeline & Sync** for automated review of PRs modifying `test/` or `src/**/test/` files.
- Updated **Check AI Credits & Quotas** and **Run Dry-Run Check** to mount the companion worker credentials volume and report live worker readiness alongside LLM credit/quota checks.
- Upgraded `@start9labs/start-sdk` to `^4.0.0` with seamless `0.1.0:3` -> `0.2.0:0` upgrade continuity.

## 0.1.0:3

- Added zero-token pre-audit credit and quota guards: DeepSeek `GET /user/balance` floor (default `$0.50` USD), Antigravity `agy usage --json` 5-hour (`30%`) and weekly (`10%`) quota floors, and `useG1Credits: false` session safeguard.
- Added **Actions -> Check AI Credits & Quotas** UI action (backed by `bitcoin-review-bot check-credits --all`) to display live DeepSeek balances and Antigravity 5h/weekly quotas without spending tokens, plus live credit status in **Run Dry-Run Check**.
- Fixed `SIGINT`/`SIGTERM` signal handler deadlock in continuous polling loops (`_cmd_poll_loop`, `_cmd_sync_upstream_loop`) by using a lock-free stop flag instead of `Event.set()`.

## 0.1.0:2

- Neutralized cross-repo GitHub issue/PR/discussion URLs, `owner/repo#N` references, and `@mentions` in mirrored PR bodies and AI review comments (preserving code blocks, inline code spans, and `Upstream commit:` dedup links) to prevent upstream timeline `cross-referenced` noise and unwanted pings.
- Added `BITCOIN_REVIEW_BOT_DISABLE_GH=1` opt-out to force the stdlib HTTPS REST fallback even when `gh` is installed.

## 0.1.0:1

- Added **Actions -> Export Sync State** (read-only mount, works while running, one-click copy or download of `direct_sync_state.json`).
- Exposed **Fallback on Single-Model Failure** toggle in **Configure Pipeline & Sync**, defaulting to OFF (`fallback_on_failure = false`) so incomplete dual-model runs abort and retry cleanly on the next poll cycle.
- Increased **Run Dry-Run Check** and initial git clone/fetch timeouts to 1 hour (`3600s`) with improved exit-signal/timeout reporting.
- Enabled unbuffered Python output (`PYTHONUNBUFFERED=1`) for real-time StartOS service logs and added automatic cleanup for interrupted initial clones.

## 0.1.0:0

- Initial StartOS 0.4.2+ `.s9pk` package for `bitcoin-review-bot` (`sync-upstream` daemon with DeepSeek API + Antigravity CLI).
- Added UI actions for **Configure Credentials**, **Configure Pipeline & Sync**, **Import Sync State**, and **Run Dry-Run Check**, with critical startup tasks requiring credentials and repository configuration.
