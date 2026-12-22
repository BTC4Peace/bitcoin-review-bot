# Cryptography & libsecp256k1 Baseline Checklist

- [ ] **Secret Zeroization**: Confirm private keys, seeds, nonces, passphrases, shared secrets, keystreams, and intermediate secret states are cleared with non-optimizable `memory_cleanse` / secure allocators rather than plain `memset`.
- [ ] **Copy, Move & Exit Paths**: Inspect destructors, copy/move constructors and assignments, rekey/reset/seek transitions, buffer reallocations, early returns, and exception paths for uncleared secret copies or internal staging buffers.
- [ ] **Constant-Time Discipline**: Ensure secret data does not drive branches, array/table indexing, or variable-time division/modulo; verify MAC/tag comparisons use constant-time equality.
- [ ] **Declassification Scope**: When marking structs or outputs public for CT verification, inspect every member and internal staging/padding buffer for lingering secret material.
- [ ] **Arithmetic & Protocol Hygiene**: Check limb bounds, carry/borrow, zero/out-of-range scalar rejection, point-at-infinity and canonical encoding checks, nonce/IV uniqueness across retries/rekeys, AEAD auth-before-use, domain separation, and CSPRNG entropy mixing.
