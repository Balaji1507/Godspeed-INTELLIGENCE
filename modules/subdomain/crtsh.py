"""Certificate Transparency passive subdomain discovery."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import requests

from core.base_module import OSINTModule


class CRTShModule(OSINTModule):
    name = "crtsh_subdomains"

    def __init__(self, session: requests.Session | None = None, timeout: int = 20) -> None:
        self.session = session or requests.Session()
        self.timeout = timeout

    def validate(self, target: str) -> bool:
        return "." in target

    def collect(self, target: str) -> dict[str, Any]:
        url = f"https://crt.sh/?q=%25.{target}&output=json"
        try:
            response = self.session.get(url, timeout=self.timeout)
            response.raise_for_status()
            raw = response.json()
        except (requests.RequestException, ValueError) as exc:
            return {
                "status": "failed",
                "target": target,
                "source": "crt.sh",
                "source_url": url,
                "collected_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                "raw": [],
                "stderr": str(exc),
            }
        return {
            "status": "completed",
            "target": target,
            "source": "crt.sh",
            "source_url": url,
            "collected_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "raw": raw,
            "stderr": "",
        }

    def normalize(self, raw_data: dict[str, Any]) -> dict[str, Any]:
        names: set[str] = set()
        raw = raw_data.get("raw", [])
        if isinstance(raw, list):
            for record in raw:
                if not isinstance(record, dict):
                    continue
                value = record.get("name_value", "")
                for name in str(value).splitlines():
                    name = name.strip().lower().lstrip("*.")
                    if name:
                        names.add(name)

        findings = [
            {
                "type": "subdomain",
                "category": "certificate_transparency",
                "value": name,
                "domain": raw_data.get("target"),
                "source": "crt.sh",
                "source_url": raw_data.get("source_url"),
                "collected_at": raw_data.get("collected_at"),
                "verification_status": "unverified",
            }
            for name in sorted(names)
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
