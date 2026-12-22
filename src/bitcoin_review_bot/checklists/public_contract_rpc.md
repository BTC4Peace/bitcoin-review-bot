# Public Contract, RPC, CLI & Config Baseline Checklist

- [ ] **RPC Schemas & Arguments**: Compare `RPCHelpMan` result/argument schemas against actual returned JSON keys/types and error codes; check omitted vs JSON `null` arguments, named vs positional parameter handling, and `.also_positional` parity with `OBJ_NAMED_PARAMS`.
- [ ] **ArgsManager & Negation Semantics**: Remember `ArgsManager::IsArgSet("-foo")` is `true` for `-nofoo`; verify negation handling, `GetBoolArg`/`GetArg` defaults, chain-specific config sections, and help-text parity.
- [ ] **REST, ZMQ, CLI & IPC Compatibility**: Check HTTP status codes, content types, binary/JSON/hex formats, CLI exit codes, and deprecation gates for breaking changes.
- [ ] **Logging Hygiene**: Check newline conventions, log-category gating, unconditional hot-path log spam, and string sanitization preserving diagnostic value.
- [ ] **Documentation & Release Notes**: Check `doc/JSON-RPC-interface.md`, `doc/REST-interface.md`, help strings, and release notes when observable behavior or required user configuration changes.
