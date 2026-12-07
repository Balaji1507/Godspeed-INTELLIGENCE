"""Passive DNS record collection."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import dns.resolver

from core.base_module import OSINTModule


class DNSModule(OSINTModule):
    name = "dns_records"

    def __init__(self, timeout: int = 5) -> None:
        self.resolver = dns.resolver.Resolver()
        self.resolver.timeout = timeout
        self.resolver.lifetime = timeout

    def validate(self, target: str) -> bool:
        return "." in target

    def collect(self, target: str) -> dict[str, Any]:
        records: dict[str, list[str]] = {}
        for record_type in ("A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"):
            try:
                answers = self.resolver.resolve(target, record_type)
                records[record_type] = [answer.to_text() for answer in answers]
            except dns.resolver.NXDOMAIN:
                records[record_type] = []
            except dns.resolver.NoAnswer:
                records[record_type] = []
            except dns.exception.DNSException:
                records[record_type] = []

        return {
            "status": "completed",
            "target": target,
            "source": "DNS",
            "source_url": f"dns://{target}",
            "collected_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "raw": records,
            "stderr": "",
        }

    def normalize(self, raw_data: dict[str, Any]) -> dict[str, Any]:
        findings = []
        for record_type, values in raw_data.get("raw", {}).items():
            for value in values:
                findings.append(
                    {
                        "type": "dns",
                        "category": record_type.lower(),
                        "value": value,
                        "domain": raw_data.get("target"),
                        "record_type": record_type,
                        "source": "DNS",
                        "source_url": f"dns://{raw_data.get('target')}",
                        "collected_at": raw_data.get("collected_at"),
                        "verification_status": "unverified",
                    }
                )
        return {
            "module": self.name,
            "status": raw_data.get("status"),
            "target": raw_data.get("target"),
            "source": raw_data.get("source"),
            "source_url": raw_data.get("source_url"),
            "collected_at": raw_data.get("collected_at"),
            "findings": findings,
        }
