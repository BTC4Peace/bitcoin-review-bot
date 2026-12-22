# Private Subsystem Audit Checklists (`deploy/docker/checklists/`)

`deploy/docker/docker-compose.yml` mounts this directory read-only into the bot container at `/data/checklists:ro` by default.

All `deploy/docker/checklists/*.md` files (except this tracked `README.example.md`) are **gitignored** so you can maintain expanded, private domain checklists locally without committing them to git.

## Recognized Checklist Filenames

Place one or more UTF-8 Markdown files (each <= 64,000 bytes, regular non-symlink files) using these exact filenames:

1. `consensus_script.md` — Consensus, validation, script, primitives, kernel, PoW, UTXO/txdb, uint256.
2. `p2p_mempool.md` — P2P networking, mempool, policy, txgraph, orphanage, addrman, Tor/I2P, compact blocks.
3. `wallet_keys_db.md` — Wallet, keys, pubkeys, PSBT, descriptors, output/address types, signet.
4. `crypto_secp256k1.md` — `src/crypto/`, `src/secp256k1/`, BIP324, RNG, secure allocators/cleanse, MuSig.
5. `state_durability.md` — UTXO cache, DB wrapper, flatfiles, undo, block storage, chainstate, snapshots, indexes, wallet DBs.
6. `concurrency_ipc.md` — Sync/locking, TSA, scheduler, threads, IPC, interfaces, init, HTTP server, validationinterface, net/node.
7. `public_contract_rpc.md` — RPC, REST, `ArgsManager`, CLI binaries, ZMQ, UI interface, public interface docs/release notes.
8. `qt_gui_lifetimes.md` — `src/qt/` GUI lifetimes, threading, model identity, usability invariants.
9. `build_ci_guix.md` — CMake, `depends/`, CI, Guix, devtools, macdeploy, Makefiles, portability.
10. `general.md` — Fallback checklist loaded automatically whenever a PR matches 0 of the 9 specialist domains above.

## Activating Private Overrides

- When `[pipeline].checklists_dir = ""` (default), `bitcoin-review-bot` uses the concise open-source baseline checklists packaged inside `bitcoin_review_bot.checklists`.
- To enable private overrides in Docker, add one or more recognized `<domain>.md` files in this folder and set in your local gitignored `deploy/docker/config.toml`:

  ```toml
  [pipeline]
  checklists_dir = "/data/checklists"
  ```

- **Fail-closed safety:** If `checklists_dir` is explicitly configured, the bot fails closed at startup/preflight if the directory is missing, symlinked, unreadable, contains an invalid/oversized/symlinked checklist file, or contains **zero** recognized `<domain>.md` files (ignoring `README.example.md`).
- Any recognized domain file omitted from `checklists_dir` falls back cleanly to its packaged baseline while present files override their matching baseline.
- Keep an independent local backup of your private `deploy/docker/checklists/*.md` files since they are excluded from git.
