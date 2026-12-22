# Concurrency, Locking & IPC Baseline Checklist

- [ ] **Lock Ordering & `REVERSE_LOCK`**: Verify lock acquisition order across `cs_main`, mempool, wallet, net, and peer locks; recheck all cached assumptions/iterators after `REVERSE_LOCK` re-acquires a lock.
- [ ] **Clang TSA Blind Spots**: Remember Clang Thread Safety Analysis does not check lock ordering and misses escaped pointers/references, lambdas, callbacks, and `NO_THREAD_SAFETY_ANALYSIS` scopes.
- [ ] **Callback & Queue Deadlocks**: Verify no thread waits on `ValidationInterface`, scheduler, or RPC completion queues while holding a lock that any queued callback can acquire.
- [ ] **Atomics & Memory Ordering**: Check `std::memory_order_relaxed` publication flags guarding non-atomic state (require `release`/`acquire` pairs when publishing data across threads).
- [ ] **Shutdown, Teardown & Lifetimes**: Check enqueue-after-stop TOCTOU races, thread join / callback unregister ordering before object destruction, and IPC/interface handle lifetimes across disconnects.
