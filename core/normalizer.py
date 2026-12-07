"""Common finding schema validation and normalization."""

from __future__ import annotations

from typing import Any


def normalize_findings(module_result: dict[str, Any]) -> list[dict[str, Any]]:
    """Extract findings and fill missing common fields."""
    findings = module_result.get("findings", [])
    if not isinstance(findings, list):
        return []

    normalized: list[dict[str, Any]] = []
    for index, finding in enumerate(findings, start=1):
        if not isinstance(finding, dict):
            continue
        item = dict(finding)
        item.setdefault("id", f"F-{index:04d}")
        item.setdefault("value", "")
        item.setdefault("verification_status", "unverified")
        item.setdefault("collected_at", module_result.get("collected_at"))
        item.setdefault("source", module_result.get("source"))
        item.setdefault("source_url", module_result.get("source_url"))
        normalized.append(item)
    return normalized
