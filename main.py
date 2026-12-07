"""MASTER OSINT command-line entry point."""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

from core.correlation import build_relationships
from core.deduplicator import deduplicate_findings
from core.evidence import store_evidence
from core.normalizer import normalize_findings
from core.orchestrator import CollectionOrchestrator
from core.target_manager import TargetManager
from core.visualization import visualization_data
from database.db import InvestigationDatabase
from modules.dns.dns import DNSModule
from modules.domain.rdap import RDAPDomainModule
from modules.email.public_email import PublicEmailModule
from modules.github.github import GitHubModule
from modules.historical.wayback import WaybackModule
from modules.organization.organization import OrganizationModule
from modules.subdomain.crtsh import CRTShModule
from modules.username.sherlock import SherlockModule
from modules.username.whatsmyname import WhatsMyNameModule
from modules.website.website import WebsiteModule
from reports.generator import ReportGenerator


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
    investigate.add_argument(
        "--modules",
        default=None,
        help="Comma-separated module names; defaults by target type",
    )
    investigate.add_argument(
        "--pdf",
        action="store_true",
        help="Generate a PDF report when WeasyPrint is available",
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

    list_investigations = subparsers.add_parser(
        "list-investigations",
        help="List previous investigations from SQLite",
    )
    list_investigations.add_argument(
        "--database",
        type=Path,
        default=Path("output/master_osint.db"),
    )

    show_investigation = subparsers.add_parser(
        "show-investigation",
        help="Retrieve a previous investigation from SQLite",
    )
    show_investigation.add_argument("--id", required=True)
    show_investigation.add_argument(
        "--database",
        type=Path,
        default=Path("output/master_osint.db"),
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command is None:
        parser.print_help()
        return 0

    if args.command == "list-investigations":
        database = InvestigationDatabase(args.database)
        database.initialize()
        print(json.dumps(database.list_investigations(), indent=2, ensure_ascii=False))
        return 0

    if args.command == "show-investigation":
        database = InvestigationDatabase(args.database)
        database.initialize()
        record = database.get_investigation(args.id)
        if record is None:
            parser.error(f"investigation not found: {args.id}")
        print(json.dumps(record, indent=2, ensure_ascii=False))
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

    if args.command == "investigate":
        module_map = {
            "rdap": RDAPDomainModule(),
            "dns": DNSModule(),
            "crtsh": CRTShModule(),
            "website": WebsiteModule(),
            "organization": OrganizationModule(),
            "wayback": WaybackModule(),
            "github": GitHubModule(),
            "public_email": PublicEmailModule(),
            "sherlock": SherlockModule(),
            "whatsmyname": WhatsMyNameModule(),
        }

        defaults = {
            "domain": ["rdap", "dns", "crtsh", "website", "organization", "wayback"],
            "email": ["public_email"],
            "username": ["sherlock", "whatsmyname"],
        }
        if args.modules:
            names = [name.strip() for name in args.modules.split(",") if name.strip()]
            unknown = [name for name in names if name not in module_map]
            if unknown:
                parser.error(
                    "unknown module(s): "
                    + ", ".join(unknown)
                    + "; available: "
                    + ", ".join(sorted(module_map))
                )
        else:
            names = defaults[target.type]

        run_timestamp = datetime.now(timezone.utc)
        investigation_id = (
            f"INV-{run_timestamp.strftime('%Y%m%d-%H%M%S')}-"
            f"{target.normalized[:12].replace('@', '_').replace('.', '_')}"
        )
        collection_results = CollectionOrchestrator().run(
            [module_map[name] for name in names],
            target.normalized,
        )

        evidence_records = []
        findings: list[dict] = []
        module_summary = []
        evidence_dir = output_dir / "evidence"
        for result in collection_results:
            normalized = result.normalized
            normalized_findings = normalize_findings(normalized)
            findings.extend(normalized_findings)
            evidence_record = store_evidence(
                evidence_dir,
                investigation_id,
                result.name,
                result.raw,
            )
            evidence_records.append(evidence_record)
            module_summary.append(
                {
                    "name": result.name,
                    "status": result.status,
                    "finding_count": len(normalized_findings),
                }
            )

        findings = deduplicate_findings(findings)
        relationships = build_relationships(findings)
        visualization = visualization_data(target.normalized, findings)

        report = {
            "investigation_details": {
                "investigation_id": investigation_id,
                "target": target.normalized,
                "target_type": target.type,
                "created_at": run_timestamp.isoformat().replace("+00:00", "Z"),
                "collection_scope": "Passive public sources",
                "authorized": True,
                "passive_only": True,
            },
            "module_summary": module_summary,
            "findings": findings,
            "relationships": relationships,
            "visualization": visualization,
            "evidence": evidence_records,
            "warnings": [
                "Collected data is unverified unless independently confirmed.",
                "No AI-generated interpretation or recommendations are included.",
            ],
        }

        database = InvestigationDatabase(output_dir / "master_osint.db")
        database.initialize()
        database.create_investigation(
            investigation_id,
            target.normalized,
            target.type,
            report["investigation_details"]["created_at"],
        )
        database.store_findings(investigation_id, findings)
        database.store_evidence(investigation_id, evidence_records)

        report_paths = ReportGenerator(output_dir / "reports").generate(
            investigation_id,
            report,
            generate_pdf=args.pdf,
        )

        print(json.dumps(report, indent=2, ensure_ascii=False))
        for report_format, path in report_paths.items():
            print(f"{report_format.upper()} report saved to: {path}")
        print(f"SQLite database saved to: {database.database_path}")
        print(f"Target record saved to: {target_file}")
        return 0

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
