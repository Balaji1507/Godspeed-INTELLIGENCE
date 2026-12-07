"""Sherlock username profile collection adapter."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from core.base_module import OSINTModule


class SherlockModule(OSINTModule):
    """Run Sherlock passively and normalize public profile claims."""

    name = "sherlock_username"

    def __init__(
        self,
        executable: str | None = None,
        runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
        timeout: int = 30,
    ) -> None:
        self.executable = executable
        self.runner = runner or subprocess.run
        self.timeout = timeout

    def validate(self, target: str) -> bool:
        target = target.strip()
        return bool(target) and not any(char.isspace() for char in target)

    def collect(self, target: str) -> dict[str, Any]:
        if not self.validate(target):
            return self._status_result(target, "invalid_target")

        executable = self.executable or shutil.which("sherlock")
        if not executable:
            return self._status_result(target, "tool_not_available")

        try:
            with tempfile.TemporaryDirectory(prefix="master-osint-") as temp_dir:
                json_output = Path(temp_dir) / "sherlock.json"
                completed = self.runner(
                    [
                        executable,
                        target,
                        "--json",
                        str(json_output),
                        "--timeout",
                        str(self.timeout),
                    ],
                    capture_output=True,
                    text=True,
                    timeout=max(self.timeout + 10, 40),
                    check=False,
                )

                raw: Any = {}
                if json_output.is_file():
                    raw = json.loads(json_output.read_text(encoding="utf-8"))
                elif completed.stdout.strip():
                    try:
                        raw = json.loads(completed.stdout)
                    except json.JSONDecodeError:
                        raw = {"text_output": completed.stdout}

                raw_bytes = json.dumps(raw, ensure_ascii=False).encode("utf-8")
                return {
                    "status": "completed" if completed.returncode == 0 else "failed",
                    "returncode": completed.returncode,
                    "target": target,
                    "source": "Sherlock",
                    "source_url": "https://github.com/sherlock-project/sherlock",
                    "collected_at": self._utc_now(),
                    "sha256": hashlib.sha256(raw_bytes).hexdigest(),
                    "raw": raw,
                    "stderr": completed.stderr.strip(),
                }
        except subprocess.TimeoutExpired:
            return self._status_result(target, "timeout")
        except (OSError, json.JSONDecodeError) as exc:
            return self._status_result(target, "collection_error", str(exc))

    def normalize(self, raw_data: dict[str, Any]) -> dict[str, Any]:
        findings: list[dict[str, Any]] = []
        raw = raw_data.get("raw", {})

        if isinstance(raw, dict):
            for username, platforms in raw.items():
                if not isinstance(platforms, dict):
                    continue
                for platform, details in platforms.items():
                    url = self._extract_url(details)
                    if url:
                        findings.append(
                            self._finding(platform, url, raw_data, username)
                        )

        if isinstance(raw, list):
            for item in raw:
                if not isinstance(item, dict):
                    continue
                platform = str(item.get("platform") or item.get("site") or "")
                url = str(
                    item.get("url")
                    or item.get("url_user")
                    or item.get("url_main")
                    or ""
                )
                if platform and url:
                    findings.append(self._finding(platform, url, raw_data))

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
    def _extract_url(details: Any) -> str:
        if isinstance(details, str):
            return details
        if not isinstance(details, dict):
            return ""

        status = details.get("status")
        if isinstance(status, dict) and status.get("status") != "Claimed":
            return ""
        for key in ("url_user", "url", "url_main"):
            value = details.get(key)
            if isinstance(value, str) and value.startswith(("http://", "https://")):
                return value
        return ""

    @staticmethod
    def _finding(
        platform: str,
        url: str,
        raw_data: dict[str, Any],
        username: str = "",
    ) -> dict[str, Any]:
        return {
            "type": "username_profile",
            "category": "public_profile",
            "value": url,
            "platform": platform,
            "username": username or raw_data.get("target"),
            "source": raw_data.get("source"),
            "source_url": url,
            "collected_at": raw_data.get("collected_at"),
            "verification_status": "unverified",
        }

    @staticmethod
    def _status_result(
        target: str,
        status: str,
        error: str = "",
    ) -> dict[str, Any]:
        return {
            "status": status,
            "returncode": None,
            "target": target,
            "source": "Sherlock",
            "source_url": "https://github.com/sherlock-project/sherlock",
            "collected_at": SherlockModule._utc_now(),
            "sha256": "",
            "raw": {},
            "stderr": error,
        }

    @staticmethod
    def _utc_now() -> str:
        return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
