"""Launcher for the unified Hunter CLI: `python hunter.py estado`.

Equivalent to `python -m huntersuite.cli` from this folder. See
docs/cli.md for the subcommands.
"""
from huntersuite.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
