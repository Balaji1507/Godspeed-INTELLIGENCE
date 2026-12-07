"""MASTER OSINT command-line entry point."""

from __future__ import annotations

import argparse
from typing import Sequence


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line parser."""
    parser = argparse.ArgumentParser(
        prog="master-osint",
        description="MASTER OSINT - Unified Passive OSINT Collection",
    )
    parser.add_argument(
        "--version",
        action="version",
        version="MASTER OSINT 0.1.0",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI."""
    parser = build_parser()
    parser.parse_args(argv)
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
