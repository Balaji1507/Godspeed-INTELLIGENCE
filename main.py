"""MASTER OSINT command-line entry point."""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict
from pathlib import Path
from typing import Sequence

from core.target_manager import TargetManager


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
    subparsers = parser.add_subparsers(dest="command")

    investigate = subparsers.add_parser(
        "investigate",
        help="Create an authorized passive investigation",
    )
    investigate.add_argument("--target", required=True, help="Domain, username, or email")
    investigate.add_argument(
        "--authorized",
        action="store_true",
        help="Confirm that you are authorized to investigate the target",
    )
    investigate.add_argument(
        "--output",
        type=Path,
        default=Path("output"),
        help="Investigation output directory",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command is None:
        parser.print_help()
        return 0

    target_manager = TargetManager()
    try:
        target = target_manager.validate(args.target)
    except ValueError as exc:
        parser.error(str(exc))

    if not args.authorized:
        parser.error(
            "authorization confirmation required; use --authorized for an "
            "authorized passive investigation"
        )

    output_dir = args.output
    output_dir.mkdir(parents=True, exist_ok=True)
    target_file = output_dir / "target.json"
    record = asdict(target)
    record["authorized"] = True
    record["passive_only"] = True
    target_file.write_text(
        json.dumps(record, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    print(json.dumps(record, indent=2, ensure_ascii=False))
    print(f"Target record saved to: {target_file}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
