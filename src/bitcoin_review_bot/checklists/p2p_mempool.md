# P2P Networking & Mempool Baseline Checklist

- [ ] **Peer Input Bounds & Deserialization**: Verify peer-controlled sizes, counts, order, and repetition after protocol limits; check for CPU, memory, disk, or log amplification.
- [ ] **Keying & Rejection Filters**: Separate `txid`, `wtxid`, block-hash, and peer keying; ensure witness-malleated or feerate-dependent rejections cannot poison shared caches against valid variants.
- [ ] **Mempool, Orphanage & Policy**: Check package, RBF, TRUC, ephemeral-anchor, cluster, and orphan admission/eviction/reconsideration bounds; verify per-peer vs shared limits and disconnect cleanup.
- [ ] **Sync, Queues & Stalls**: Inspect in-flight tx/block tracking, compact-block reconstruction (`cmpctblock`/`blocktxn`), low-work header presync, outbound send-queue growth, and misbehavior/discouragement races.
- [ ] **Topology & Privacy**: Check addrman tried/new bucketing, inbound eviction protection, block-relay-only isolation (no tx/addr leakage), and Tor/I2P/CJDNS/proxy leak boundaries.
