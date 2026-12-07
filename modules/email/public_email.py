"""Public email discovery from an authorized public website."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

import requests

from core.base_module import OSINTModule


class PublicEmailModule(OSINTModule):
    name = "public_email"
    _pattern = re.compile(
        r"(?<![A-Za-z0-9.!#$%&'*+/=?^_`{|}~-])"
        r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+"
        r"@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
        r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+"
    )

    def __init__(self, session: requests.Session | None = None, timeout: int = 15) -> None:
        self.session = session or requests.Session()
        self.timeout = timeout

    def validate(self, target: str) -> bool:
        return "@" in target or "." in target

    def collect(self, target: str) -> dict[str, Any]:
        domain = target.rsplit("@", 1)[1] if "@" in target else target
        url = f"https://{domain}/"
        try:
            response = self.session.get(
                url,
                timeout=self.timeout,
                headers={"User-Agent": "MASTER-OSINT-Passive-Collection/0.1"},
            )
            response.raise_for_status()
            emails = sorted(set(self._pattern.findall(response.text)))
        except requests.RequestException as exc:
            return {
                "status": "failed",
                "target": target,
                "source": "Public website",
                "source_url": url,
                "collected_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                "raw": {},
                "stderr": str(exc),
            }

        return {
            "status": "completed",
            "target": target,
            "source": "Public website",
            "source_url": url,
            "collected_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "raw": {"emails": emails, "domain": domain},
            "stderr": "",
        }

    def normalize(self, raw_data: dict[str, Any]) -> dict[str, Any]:
        raw = raw_data.get("raw", {})
        findings = []
        emails = raw.get("emails", []) if isinstance(raw, dict) else []
        for email in emails:
            findings.append(
                {
                    "type": "public_email",
                    "category": "public_email",
                    "value": email,
                    "domain": raw.get("domain"),
                    "source": raw_data.get("source"),
                    "source_url": raw_data.get("source_url"),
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
