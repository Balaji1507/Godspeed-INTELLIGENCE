"""MASTER OSINT command-line entry point."""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict
from pathlib import Path
from typing import Sequence

from core.target_manager import TargetManager
from modules.username.sherlock import SherlockModule
from modules.username.whatsmyname import WhatsMyNameModule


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

    collect_username = subparsers.add_parser(
        "collect-username",
        help="Collect public username profiles with Sherlock",
    )
    collect_username.add_argument("--target", required=True)
    collect_username.add_argument("--authorized", action="store_true")
    collect_username.add_argument(
        "--timeout",
        type=int,
        default=30,
        help="Sherlock timeout in seconds",
    )
    collect_username.add_argument(
        "--output",
        type=Path,
        default=Path("output"),
    )
    collect_username.add_argument(
        "--sherlock",
        default=None,
        help="Optional path or executable name for Sherlock",
    )

    collect_whatsmyname = subparsers.add_parser(
        "collect-whatsmyname",
        help="Collect public username profiles with WhatsMyName",
    )
    collect_whatsmyname.add_argument("--target", required=True)
    collect_whatsmyname.add_argument("--authorized", action="store_true")
    collect_whatsmyname.add_argument(
        "--timeout",
        type=int,
        default=10,
    )
    collect_whatsmyname.add_argument(
        "--max-sites",
        type=int,
        default=100,
    )
    collect_whatsmyname.add_argument(
        "--output",
        type=Path,
        default=Path("output"),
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

    if args.command == "collect-username":
        if target.type != "username":
            parser.error("collect-username requires a username target")

        module = SherlockModule(
            executable=args.sherlock,
            timeout=args.timeout,
        )
        raw = module.collect(target.normalized)
        normalized = module.normalize(raw)

        raw_file = output_dir / "sherlock_raw.json"
        normalized_file = output_dir / "sherlock_normalized.json"
        module.write_json(raw_file, raw)
        module.write_json(normalized_file, normalized)

        print(json.dumps(normalized, indent=2, ensure_ascii=False))
        print(f"Raw output saved to: {raw_file}")
        print(f"Normalized output saved to: {normalized_file}")
        return 0

    if args.command == "collect-whatsmyname":
        if target.type != "username":
            parser.error("collect-whatsmyname requires a username target")

        module = WhatsMyNameModule(
            timeout=args.timeout,
            max_sites=args.max_sites,
        )
        raw = module.collect(target.normalized)
        normalized = module.normalize(raw)

        raw_file = output_dir / "whatsmyname_raw.json"
        normalized_file = output_dir / "whatsmyname_normalized.json"
        module.write_json(raw_file, raw)
        module.write_json(normalized_file, normalized)

        print(json.dumps(normalized, indent=2, ensure_ascii=False))
        print(f"Raw output saved to: {raw_file}")
        print(f"Normalized output saved to: {normalized_file}")
        return 0

    print(json.dumps(record, indent=2, ensure_ascii=False))
    print(f"Target record saved to: {target_file}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
