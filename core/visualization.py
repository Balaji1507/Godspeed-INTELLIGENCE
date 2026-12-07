"""Deterministic collection visualization data."""

from __future__ import annotations

from collections import Counter
from typing import Any


def visualization_data(
    target: str,
    findings: list[dict[str, Any]],
) -> dict[str, Any]:
    nodes = [{"id": target, "label": target, "type": "target"}]
    edges: list[dict[str, str]] = []
    categories = Counter()

    for finding in findings:
        value = str(finding.get("value", "")).strip()
        category = str(finding.get("category", "unknown"))
        if not value:
            continue
        categories[category] += 1
        node_id = f"{finding.get('type', 'finding')}:{value}"
        if not any(node["id"] == node_id for node in nodes):
            nodes.append(
                {
                    "id": node_id,
                    "label": value,
                    "type": str(finding.get("type", "finding")),
                }
            )
        edges.append(
            {
                "from": target,
                "to": node_id,
                "relation": str(finding.get("type", "related_to")),
            }
        )

    return {
        "nodes": nodes,
        "edges": edges,
        "category_counts": dict(sorted(categories.items())),
    }
