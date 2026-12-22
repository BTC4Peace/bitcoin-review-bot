# Build System, CI, Depends & Guix Baseline Checklist

- [ ] **CMake Targets & Visibility**: Verify missing link libraries, `PRIVATE`/`PUBLIC`/`INTERFACE` propagation, header/source lists, and package-discovery fallbacks.
- [ ] **Optional Feature Toggles**: Trace builds with wallet, GUI, CLI/tx/util tools, IPC, ZMQ, benchmarks, fuzzers, or kernel library toggled ON or OFF.
- [ ] **Depends & Cross-Compilation**: Check dependency checksums, patch applicability, and host-vs-target tool separation.
- [ ] **Guix Reproducibility & CI Safety**: Check deterministic timestamps, host-path leakage, archive/link ordering, sanitizer/test-runner flags, and CI workflow permissions/triggers.
- [ ] **Portability**: Verify glibc vs musl, macOS, BSD, and Windows API differences, endianness, 32-bit `size_t`/`long` vs `int64_t` widths, and the minimum C++20 compiler/stdlib floor.
