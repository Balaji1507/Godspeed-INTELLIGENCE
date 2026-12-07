"""Deterministic finding deduplication."""

from __future__ import annotations

from typing import Any


def deduplicate_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Remove exact duplicates by type, value, source URL, and source."""
    unique: dict[tuple[Any, ...], dict[str, Any]] = {}
    for finding in findings:
        key = (
            finding.get("type"),
            finding.get("value"),
            finding.get("source_url"),
            finding.get("source"),
        )
        unique.setdefault(key, dict(finding))
    return list(unique.values())
