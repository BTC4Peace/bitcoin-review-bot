# Qt GUI Lifetimes & Interaction Baseline Checklist

- [ ] **Qt Ownership, Thread Affinity & Teardown**: Verify parent-child ownership, `QPointer`/guard lifetimes, queued cross-thread signal/slot connections, and safe teardown during wallet unload or node shutdown.
- [ ] **Single-Activation & Busy Guards**: Ensure clicks, Enter, Space, keyboard shortcuts, and repeats cannot double-trigger send/sign/wallet operations.
- [ ] **Dismiss vs Cancel Policy**: Verify Escape, Back, window close, and dialog dismissal cannot commit a cancelled operation or reopen abandoned UI on delayed async results.
- [ ] **Item Identity Across Model Updates**: Ensure sorting, filtering, row removal, and delegate reuse never apply an action or deferred callback to the wrong wallet, transaction, or recipient.
- [ ] **Wallet State & Input Preservation**: Verify displayed amounts, units, fees, addresses, and selected wallet match backend calls (never rely solely on disabled buttons), and check that backend refreshes do not clobber unfinished user edits.
