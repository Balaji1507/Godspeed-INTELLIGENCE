"""Public organization collection through GitHub and public website data."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import requests

from core.base_module import OSINTModule


class OrganizationModule(OSINTModule):
    name = "organization_public"

    def __init__(self, session: requests.Session | None = None, timeout: int = 15) -> None:
        self.session = session or requests.Session()
        self.timeout = timeout

    def validate(self, target: str) -> bool:
        return bool(target) and len(target) <= 100

    def collect(self, target: str) -> dict[str, Any]:
        account = target.split(".")[0]
        url = f"https://api.github.com/orgs/{account}"
        try:
            response = self.session.get(
                url,
                timeout=self.timeout,
                headers={"Accept": "application/vnd.github+json"},
            )
            if response.status_code == 404:
                return self._status(target, "not_found")
            response.raise_for_status()
            raw = response.json()
        except (requests.RequestException, ValueError) as exc:
            return self._status(target, "failed", str(exc))
        return {
            "status": "completed",
            "target": target,
            "source": "GitHub Organization API",
            "source_url": url,
            "collected_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "raw": raw,
            "stderr": "",
        }

    def normalize(self, raw_data: dict[str, Any]) -> dict[str, Any]:
        raw = raw_data.get("raw", {})
        findings = []
        if isinstance(raw, dict) and raw:
            findings.append(
                {
                    "type": "organization",
                    "category": "public_organization",
                    "value": raw.get("login") or raw_data.get("target"),
                    "name": raw.get("name"),
                    "website": raw.get("blog"),
                    "email": raw.get("email"),
                    "location": raw.get("location"),
                    "public_repositories": raw.get("public_repos"),
                    "source": "GitHub Organization API",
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

    @staticmethod
    def _status(target: str, status: str, error: str = "") -> dict[str, Any]:
        return {
            "status": status,
            "target": target,
            "source": "GitHub Organization API",
            "source_url": f"https://api.github.com/orgs/{target.split('.')[0]}",
            "collected_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "raw": {},
            "stderr": error,
        }
