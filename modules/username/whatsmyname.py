"""WhatsMyName username profile collection adapter."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any

import requests

from core.base_module import OSINTModule


class WhatsMyNameModule(OSINTModule):
    """Check public WhatsMyName profile definitions for a username."""

    name = "whatsmyname_username"
    catalog_url = (
        "https://raw.githubusercontent.com/WebBreacher/"
        "WhatsMyName/main/wmn-data.json"
    )

    def __init__(
        self,
        session: requests.Session | None = None,
        timeout: int = 10,
        max_sites: int = 100,
    ) -> None:
        self.session = session or requests.Session()
        self.timeout = timeout
        self.max_sites = max_sites

    def validate(self, target: str) -> bool:
        target = target.strip()
        return (
            2 <= len(target) <= 64
            and all(char.isalnum() or char in "._-" for char in target)
        )

    def collect(self, target: str) -> dict[str, Any]:
        if not self.validate(target):
            return self._status_result(target, "invalid_target")

        try:
            catalog_response = self.session.get(
                self.catalog_url,
                timeout=self.timeout,
                headers={"Accept": "application/json"},
            )
            catalog_response.raise_for_status()
            catalog = catalog_response.json()
        except (requests.RequestException, json.JSONDecodeError, ValueError) as exc:
            return self._status_result(target, "catalog_error", str(exc))

        sites = catalog.get("sites", []) if isinstance(catalog, dict) else catalog
        if not isinstance(sites, list):
            return self._status_result(target, "catalog_error", "invalid catalog format")

        profiles: list[dict[str, Any]] = []
        for site in sites[: self.max_sites]:
            if not isinstance(site, dict):
                continue
            uri_template = site.get("uri_check")
            name = site.get("name")
            if not isinstance(uri_template, str) or not isinstance(name, str):
                continue
            if "{account}" not in uri_template:
                continue

            url = uri_template.replace("{account}", target)
            try:
                response = self.session.get(
                    url,
                    timeout=self.timeout,
                    headers={"User-Agent": "MASTER-OSINT-Passive-Collection/0.1"},
                )
                claimed = self._is_claimed(response, site)
            except requests.RequestException:
                continue

            if claimed:
                profiles.append({"platform": name, "url": url, "status": "Claimed"})

        raw = {"catalog": catalog, "profiles": profiles}
        raw_bytes = json.dumps(raw, ensure_ascii=False).encode("utf-8")
        return {
            "status": "completed",
            "target": target,
            "source": "WhatsMyName",
            "source_url": "https://github.com/WebBreacher/WhatsMyName",
            "collected_at": self._utc_now(),
            "sha256": hashlib.sha256(raw_bytes).hexdigest(),
            "raw": raw,
            "stderr": "",
        }

    def normalize(self, raw_data: dict[str, Any]) -> dict[str, Any]:
        findings: list[dict[str, Any]] = []
        raw = raw_data.get("raw", {})
        profiles = raw.get("profiles", []) if isinstance(raw, dict) else []

        for profile in profiles:
            if not isinstance(profile, dict):
                continue
            platform = profile.get("platform")
            url = profile.get("url")
            if not isinstance(platform, str) or not isinstance(url, str):
                continue
            findings.append(
                {
                    "type": "username_profile",
                    "category": "public_profile",
                    "value": url,
                    "platform": platform,
                    "username": raw_data.get("target"),
                    "source": raw_data.get("source"),
                    "source_url": url,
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
            "raw_sha256": raw_data.get("sha256"),
            "findings": findings,
        }

    @staticmethod
    def _is_claimed(response: requests.Response, site: dict[str, Any]) -> bool:
        expected_code = site.get("e_code")
        if isinstance(expected_code, int) and response.status_code != expected_code:
            return False

        expected_text = site.get("e_string")
        if isinstance(expected_text, str) and expected_text not in response.text:
            return False

        missing_code = site.get("m_code")
        if isinstance(missing_code, int) and response.status_code == missing_code:
            return False

        missing_text = site.get("m_string")
        if isinstance(missing_text, str) and missing_text in response.text:
            return False

        return True

    @staticmethod
    def _status_result(
        target: str,
        status: str,
        error: str = "",
    ) -> dict[str, Any]:
        return {
            "status": status,
            "target": target,
            "source": "WhatsMyName",
            "source_url": "https://github.com/WebBreacher/WhatsMyName",
            "collected_at": WhatsMyNameModule._utc_now(),
            "sha256": "",
            "raw": {},
            "stderr": error,
        }

    @staticmethod
    def _utc_now() -> str:
        return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
