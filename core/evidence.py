"""Evidence storage and SHA256 manifest generation."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def store_evidence(
    evidence_root: str | Path,
    investigation_id: str,
    module_name: str,
    raw_data: dict[str, Any],
) -> dict[str, Any]:
    """Write raw module output and return a manifest record."""
    raw_dir = Path(evidence_root) / investigation_id / "raw"
    manifests_dir = Path(evidence_root) / investigation_id / "manifests"
    raw_dir.mkdir(parents=True, exist_ok=True)
    manifests_dir.mkdir(parents=True, exist_ok=True)

    raw_path = raw_dir / f"{module_name}.json"
    encoded = (
        json.dumps(raw_data, indent=2, ensure_ascii=False) + "\n"
    ).encode("utf-8")
    raw_path.write_bytes(encoded)

    manifest_path = manifests_dir / "evidence_manifest.json"
    if manifest_path.is_file():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        existing_records = manifest.get("records", [])
        if not isinstance(existing_records, list):
            existing_records = []
    else:
        existing_records = []

    record = {
        "evidence_id": f"E-{len(existing_records) + 1:04d}",
        "module": module_name,
        "source": raw_data.get("source", ""),
        "source_url": raw_data.get("source_url", ""),
        "collected_at": raw_data.get(
            "collected_at",
            datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        ),
        "raw_output": str(raw_path),
        "sha256": sha256_bytes(encoded),
    }

    records = list(existing_records)
    records.append(record)
    manifest_path.write_text(
        json.dumps({"investigation_id": investigation_id, "records": records}, indent=2),
        encoding="utf-8",
    )
    return record
