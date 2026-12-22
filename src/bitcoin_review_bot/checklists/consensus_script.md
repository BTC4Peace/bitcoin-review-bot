# Consensus & Script Verification Baseline Checklist

- [ ] **Consensus vs Policy Separation**: Distinguish mandatory consensus rules from mempool/relay standardness flags (e.g., `CLEANSTACK`, `MINIMALDATA`, `MINIMALIF`, `NULLDUMMY`, upgradable NOPs).
- [ ] **Validation Stage & Divergence**: Separate header checks, mempool admission, block connection, and chain activation; check for any base-vs-head consensus split under identical parent chain and active rules.
- [ ] **Script & Witness Parsing**: Verify legacy, P2SH, SegWit v0, Taproot key/script paths, and unknown witness/leaf versions; check annex stripping order, control-block/leaf-version masking, and stack/sigops limits.
- [ ] **Sighash & Locktime Commitments**: Check sighash modes (`ALL`, `NONE`, `SINGLE`, `ANYONECANPAY`), prevout/amount/annex commitments, and height-vs-MTP locktime boundaries.
- [ ] **Caches, UTXO & Undo Symmetry**: Verify signature/script cache keys cover all required flags/context; check UTXO `DIRTY`/`FRESH` transitions, invalid-block failure caching against witness malleation, and block disconnect/reconnect undo symmetry.
- [ ] **Determinism & Block Construction**: Guard against signed overflow, `char` signedness, non-strict-weak-order comparators, float nondeterminism, weight/sigop accounting, and coinbase subsidy + fee overflow.
