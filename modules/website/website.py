"""Passive public website header and technology collection."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import requests

from core.base_module import OSINTModule


class WebsiteModule(OSINTModule):
    name = "public_website"

    def __init__(self, session: requests.Session | None = None, timeout: int = 15) -> None:
        self.session = session or requests.Session()
        self.timeout = timeout

    def validate(self, target: str) -> bool:
        return "." in target

    def collect(self, target: str) -> dict[str, Any]:
        url = f"https://{target}/"
        try:
            response = self.session.get(
                url,
                timeout=self.timeout,
                headers={"User-Agent": "MASTER-OSINT-Passive-Collection/0.1"},
            )
            response.raise_for_status()
            raw = {
                "url": url,
                "status_code": response.status_code,
                "headers": dict(response.headers),
                "body_preview": response.text[:5000],
            }
        except requests.RequestException as exc:
            return {
                "status": "failed",
                "target": target,
                "source": "Public HTTP",
                "source_url": url,
                "collected_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                "raw": {},
                "stderr": str(exc),
            }
        return {
            "status": "completed",
            "target": target,
            "source": "Public HTTP",
            "source_url": url,
            "collected_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "raw": raw,
            "stderr": "",
        }

    def normalize(self, raw_data: dict[str, Any]) -> dict[str, Any]:
        raw = raw_data.get("raw", {})
        headers = raw.get("headers", {}) if isinstance(raw, dict) else {}
        findings = []
        for header in ("server", "x-powered-by", "content-type"):
            value = headers.get(header)
            if value:
                findings.append(
                    {
                        "type": "technology",
                        "category": "public_http",
                        "value": str(value),
                        "domain": raw_data.get("target"),
                        "header": header,
                        "source": "Public HTTP",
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
