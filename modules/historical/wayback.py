"""Wayback Machine CDX historical collection."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import requests

from core.base_module import OSINTModule


class WaybackModule(OSINTModule):
    name = "wayback_history"

    def __init__(self, session: requests.Session | None = None, timeout: int = 20) -> None:
        self.session = session or requests.Session()
        self.timeout = timeout

    def validate(self, target: str) -> bool:
        return "." in target

    def collect(self, target: str) -> dict[str, Any]:
        url = "https://web.archive.org/cdx/search/cdx"
        try:
            response = self.session.get(
                url,
                timeout=self.timeout,
                params={
                    "url": f"*.{target}/*",
                    "output": "json",
                    "filter": "statuscode:200",
                    "collapse": "urlkey",
                    "fl": "timestamp,original,statuscode,mimetype",
                    "limit": 1000,
                },
            )
            response.raise_for_status()
            raw = response.json()
        except (requests.RequestException, ValueError) as exc:
            return {
                "status": "failed",
                "target": target,
                "source": "Wayback Machine",
                "source_url": url,
                "collected_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                "raw": [],
                "stderr": str(exc),
            }
        return {
            "status": "completed",
            "target": target,
            "source": "Wayback Machine",
            "source_url": url,
            "collected_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "raw": raw,
            "stderr": "",
        }

    def normalize(self, raw_data: dict[str, Any]) -> dict[str, Any]:
        findings = []
        raw = raw_data.get("raw", [])
        if isinstance(raw, list) and raw:
            header = raw[0] if isinstance(raw[0], list) else []
            for row in raw[1:]:
                if not isinstance(row, list):
                    continue
                record = dict(zip(header, row))
                original = record.get("original")
                timestamp = record.get("timestamp")
                if not original:
                    continue
                findings.append(
                    {
                        "type": "historical_snapshot",
                        "category": "wayback",
                        "value": original,
                        "timestamp": timestamp,
                        "status_code": record.get("statuscode"),
                        "mime_type": record.get("mimetype"),
                        "source": "Wayback Machine",
                        "source_url": f"https://web.archive.org/web/{timestamp}/{original}",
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
