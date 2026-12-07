"""Validation and authorization-related target management."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Literal


TargetType = Literal["domain", "email", "username"]


@dataclass(frozen=True)
class Target:
    value: str
    type: TargetType
    normalized: str
    validated_at: str


class TargetManager:
    """Validate supported target types without contacting external services."""

    _email_pattern = re.compile(
        r"^(?=.{3,254}$)[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+"
        r"@(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}"
        r"[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$"
    )
    _username_pattern = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,30}[A-Za-z0-9]$")

    def validate(self, value: str) -> Target:
        """Identify and validate a domain, email, or username."""
        raw = value.strip()
        if not raw:
            raise ValueError("target cannot be empty")
        if len(raw) > 254:
            raise ValueError("target is too long")

        if raw.lower() == "localhost" or raw.lower().endswith(".localhost"):
            raise ValueError("localhost targets are not allowed")

        try:
            ipaddress.ip_address(raw)
        except ValueError:
            pass
        else:
            raise ValueError("IP addresses are outside the current target scope")

        if "@" in raw:
            return self._validate_email(raw)

        if self._looks_like_domain(raw):
            return self._validate_domain(raw)

        if self._username_pattern.fullmatch(raw):
            return Target(
                value=raw,
                type="username",
                normalized=raw.lower(),
                validated_at=self._utc_now(),
            )

        raise ValueError(
            "target must be a valid domain, username, or email address"
        )

    def _validate_email(self, value: str) -> Target:
        if not self._email_pattern.fullmatch(value):
            raise ValueError("invalid email address")
        local, domain = value.rsplit("@", 1)
        if len(local) > 64:
            raise ValueError("email local part is too long")
        normalized_domain = self._normalize_domain(domain)
        return Target(
            value=value,
            type="email",
            normalized=f"{local}@{normalized_domain}",
            validated_at=self._utc_now(),
        )

    def _validate_domain(self, value: str) -> Target:
        normalized = self._normalize_domain(value)
        if normalized == "localhost" or normalized.endswith(".localhost"):
            raise ValueError("localhost targets are not allowed")

        labels = normalized.split(".")
        if len(labels) < 2:
            raise ValueError("domain must contain at least one dot")
        if any(len(label) > 63 for label in labels):
            raise ValueError("domain label is too long")
        if any(
            not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
            for label in labels
        ):
            raise ValueError("domain contains invalid characters")

        return Target(
            value=value,
            type="domain",
            normalized=normalized,
            validated_at=self._utc_now(),
        )

    @staticmethod
    def _looks_like_domain(value: str) -> bool:
        return "." in value and not value.startswith(".") and not value.endswith(".")

    @staticmethod
    def _normalize_domain(value: str) -> str:
        domain = value.rstrip(".").lower()
        try:
            domain = domain.encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise ValueError("domain contains invalid characters") from exc
        return domain

    @staticmethod
    def _utc_now() -> str:
        return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
