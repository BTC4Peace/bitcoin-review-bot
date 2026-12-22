# Wallet, Keys & Wallet DB Baseline Checklist

- [ ] **Signing & Prevout Verification**: Separate untrusted external tx/PSBT/prevout data from wallet state; check `non_witness_utxo` vs `witness_utxo` verification, sighash commitments, descriptor/key-origin matching, and spendable vs watch-only classification.
- [ ] **Coin Selection, Fees & Change**: Derive ownership from scripts/keys (never labels/paths alone); check dust thresholds, change-dropped-to-fee burns, weight/effective-value math, locked-coin checks during selection/RBF, and unconfirmed spend conflicts.
- [ ] **Persistence & Keypool Atomicity**: Verify wallet DB batch atomicity against in-memory divergence on partial writes, keypool reservation/release, encrypted/locked wallet handling, and reorg notification races.
- [ ] **Backup, Migration & Recovery**: Distinguish irreplaceable private key/derivation state from rescan-recoverable metadata; ensure restored/migrated wallets remain spendable, not merely parseable.
- [ ] **Wallet Privacy**: Check for address reuse on change or failed broadcasts, unintended coin grouping, broadcast timing leaks, and private key/descriptor/xpub exposure in logs or RPC errors.
