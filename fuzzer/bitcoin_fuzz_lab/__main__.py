"""Module entrypoint for `python -m bitcoin_fuzz_lab`."""

from __future__ import annotations

import sys

from bitcoin_fuzz_lab.cli import main

if __name__ == "__main__":
    sys.exit(main())
