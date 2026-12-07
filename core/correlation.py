"""Rule-based relationship organization without inference or AI."""

from __future__ import annotations

from typing import Any


def build_relationships(findings: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Link findings by explicit shared values or explicit domain/email fields."""
    relationships: list[dict[str, str]] = []
    for finding in findings:
        finding_type = finding.get("type")
        value = str(finding.get("value", ""))
        if finding_type in {"subdomain", "domain"} and value:
            relationships.append(
                {
                    "from": value,
                    "relation": "belongs_to",
                    "to": str(finding.get("domain", value)),
                }
            )
        if finding_type == "public_email" and "@" in value:
            domain = value.rsplit("@", 1)[1]
            relationships.append(
                {"from": value, "relation": "associated_with_domain", "to": domain}
            )
        if finding_type == "username_profile" and value:
            relationships.append(
                {
                    "from": str(finding.get("username", "")),
                    "relation": "has_public_profile",
                    "to": value,
                }
            )
    return relationships
