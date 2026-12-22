# General Bitcoin Core Code & Maintenance Baseline Checklist

- [ ] **C++ Assertion & Error Semantics**: Verify `assert`/`Assert` (abort in release), `Assume` (returns `bool` without aborting in release; check fallthrough), and `CHECK_NONFATAL`/`NONFATAL_UNREACHABLE` (throws; check catch boundary).
- [ ] **Numeric, Bounds & Lifetime Safety**: Check integer overflow, signed/unsigned conversions, truncation, empty/zero/max boundaries, iterator invalidation, and `std::string_view`/`LIFETIMEBOUND` dangling references.
- [ ] **Caller & Invariant Consistency**: Inspect in-tree callers and overrides to verify changed preconditions, return values, and error paths agree across base and head.
- [ ] **Dead Code & Stale References**: Check whether deletions or refactors orphan helpers, constants, imports, or leave stale symbol references in unchanged files/docs.
- [ ] **Regression Test Adequacy**: Confirm changed branches, error paths, and edge cases have targeted unit, functional, or fuzz coverage.
