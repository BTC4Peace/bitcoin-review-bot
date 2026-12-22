# State Transitions & Disk Durability Baseline Checklist

- [ ] **UTXO Cache Accounting**: Check `DIRTY`/`FRESH` entry state transitions, flush/uncache ordering, and dynamic memory usage tracking across batch writes and errors.
- [ ] **Crash & Fsync Ordering**: Trace write and fsync ordering across block files, undo files, block index, recorded best block, and snapshot/dual-chainstate activation persistence.
- [ ] **Indexes & Pruning**: Verify index catch-up to the active chain, undo/block data availability under pruning, and recovery after unclean shutdown or reindex.
- [ ] **Reorgs & Mempool Reconciliation**: Verify invariants relaxed during block disconnect/reinsertion are restored before readers observe them, without violating bounds or dropping valid state.
- [ ] **Write Failure Rollback**: Trace disk-full / I/O error paths across DB batches (LevelDB, SQLite, flatfiles) to verify in-memory state does not silently diverge from durable storage.
