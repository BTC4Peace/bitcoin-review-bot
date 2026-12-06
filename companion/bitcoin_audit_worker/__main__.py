"""Module entrypoint for `python -m bitcoin_audit_worker`."""

from __future__ import annotations

from bitcoin_audit_worker.server import main

if __name__ == "__main__":
    raise SystemExit(main())
