"""RDAP domain registration collection."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import requests

from core.base_module import OSINTModule


class RDAPDomainModule(OSINTModule):
    name = "rdap_domain"

    def __init__(self, session: requests.Session | None = None, timeout: int = 15) -> None:
        self.session = session or requests.Session()
        self.timeout = timeout

    def validate(self, target: str) -> bool:
        return "." in target and not target.startswith(".")

    def collect(self, target: str) -> dict[str, Any]:
        if not self.validate(target):
            return self._status(target, "invalid_target")
        try:
            response = self.session.get(
                f"https://rdap.org/domain/{target}",
                timeout=self.timeout,
                headers={"Accept": "application/rdap+json"},
            )
            response.raise_for_status()
            raw = response.json()
        except (requests.RequestException, ValueError) as exc:
            return self._status(target, "failed", str(exc))

        return {
            "status": "completed",
            "target": target,
            "source": "RDAP",
            "source_url": f"https://rdap.org/domain/{target}",
            "collected_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "raw": raw,
            "stderr": "",
        }

    def normalize(self, raw_data: dict[str, Any]) -> dict[str, Any]:
        raw = raw_data.get("raw", {})
        nameservers = [
            item.get("ldhName") or item.get("unicodeName")
            for item in raw.get("nameservers", [])
            if isinstance(item, dict)
        ]
        events = {
            item.get("eventAction"): item.get("eventDate")
            for item in raw.get("events", [])
            if isinstance(item, dict)
        }
        findings = [
            {
                "type": "domain",
                "category": "registration",
                "value": raw.get("ldhName") or raw_data.get("target"),
                "registrar": next(
                    (
                        entity.get("handle")
                        for entity in raw.get("entities", [])
                        if isinstance(entity, dict) and "registrar" in entity.get("roles", [])
                    ),
                    "",
                ),
                "registered": events.get("registration"),
                "expires": events.get("expiration"),
                "nameservers": [name for name in nameservers if name],
                "status": raw.get("status", []),
            }
        ]
        return {
            "module": self.name,
            "status": raw_data.get("status"),
            "target": raw_data.get("target"),
            "source": raw_data.get("source"),
            "source_url": raw_data.get("source_url"),
            "collected_at": raw_data.get("collected_at"),
            "findings": findings,
        }

    @staticmethod
    def _status(target: str, status: str, error: str = "") -> dict[str, Any]:
        return {
            "status": status,
            "target": target,
            "source": "RDAP",
            "source_url": f"https://rdap.org/domain/{target}",
            "collected_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "raw": {},
            "stderr": error,
        }
