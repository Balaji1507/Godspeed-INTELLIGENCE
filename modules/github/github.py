"""Public GitHub developer and repository collection."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import requests

from core.base_module import OSINTModule


class GitHubModule(OSINTModule):
    name = "github_public"

    def __init__(
        self,
        session: requests.Session | None = None,
        token: str = "",
        timeout: int = 15,
    ) -> None:
        self.session = session or requests.Session()
        self.token = token
        self.timeout = timeout

    def validate(self, target: str) -> bool:
        return bool(target) and len(target) <= 100

    def collect(self, target: str) -> dict[str, Any]:
        headers = {"Accept": "application/vnd.github+json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        try:
            user_response = self.session.get(
                f"https://api.github.com/users/{target}",
                timeout=self.timeout,
                headers=headers,
            )
            if user_response.status_code == 404:
                return self._status(target, "not_found")
            user_response.raise_for_status()
            profile = user_response.json()

            repos_response = self.session.get(
                f"https://api.github.com/users/{target}/repos",
                timeout=self.timeout,
                headers=headers,
                params={"per_page": 100, "sort": "updated"},
            )
            repos_response.raise_for_status()
            repos = repos_response.json()
        except (requests.RequestException, ValueError) as exc:
            return self._status(target, "failed", str(exc))

        return {
            "status": "completed",
            "target": target,
            "source": "GitHub API",
            "source_url": f"https://api.github.com/users/{target}",
            "collected_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "raw": {"profile": profile, "repositories": repos},
            "stderr": "",
        }

    def normalize(self, raw_data: dict[str, Any]) -> dict[str, Any]:
        raw = raw_data.get("raw", {})
        findings = []
        profile = raw.get("profile", {}) if isinstance(raw, dict) else {}
        if isinstance(profile, dict) and profile.get("html_url"):
            findings.append(
                {
                    "type": "github_profile",
                    "category": "developer",
                    "value": profile["html_url"],
                    "login": profile.get("login"),
                    "name": profile.get("name"),
                    "company": profile.get("company"),
                    "source": "GitHub API",
                    "source_url": profile["html_url"],
                    "collected_at": raw_data.get("collected_at"),
                    "verification_status": "unverified",
                }
            )

        repos = raw.get("repositories", []) if isinstance(raw, dict) else []
        if isinstance(repos, list):
            for repo in repos:
                if not isinstance(repo, dict) or not repo.get("html_url"):
                    continue
                findings.append(
                    {
                        "type": "github_repository",
                        "category": "public_repository",
                        "value": repo["html_url"],
                        "name": repo.get("full_name"),
                        "language": repo.get("language"),
                        "topics": repo.get("topics", []),
                        "source": "GitHub API",
                        "source_url": repo["html_url"],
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
            "source": "GitHub API",
            "source_url": f"https://api.github.com/users/{target}",
            "collected_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "raw": {},
            "stderr": error,
        }
