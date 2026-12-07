"""Authorized public document metadata collection."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from core.base_module import OSINTModule


class DocumentMetadataModule(OSINTModule):
    name = "document_metadata"

    def validate(self, target: str) -> bool:
        path = Path(target)
        return path.is_file()

    def collect(self, target: str) -> dict[str, Any]:
        path = Path(target)
        if not path.is_file():
            return self._status(target, "file_not_found")

        raw: dict[str, Any] = {
            "file_name": path.name,
            "file_size": path.stat().st_size,
            "extension": path.suffix.lower(),
        }

        try:
            import fitz

            document = fitz.open(path)
            raw["pdf_metadata"] = document.metadata
            document.close()
        except (ImportError, Exception):
            raw["pdf_metadata"] = {}

        return {
            "status": "completed",
            "target": str(path),
            "source": "Local authorized document",
            "source_url": path.resolve().as_uri(),
            "collected_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "raw": raw,
            "stderr": "",
        }

    def normalize(self, raw_data: dict[str, Any]) -> dict[str, Any]:
        raw = raw_data.get("raw", {})
        metadata = raw.get("pdf_metadata", {}) if isinstance(raw, dict) else {}
        findings = []
        for key in ("author", "creationDate", "modDate", "producer", "creator", "title"):
            value = metadata.get(key) if isinstance(metadata, dict) else None
            if value:
                findings.append(
                    {
                        "type": "document_metadata",
                        "category": "pdf_metadata",
                        "value": str(value),
                        "metadata_key": key,
                        "file_name": raw.get("file_name"),
                        "source": "Local authorized document",
                        "source_url": raw_data.get("source_url"),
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
    def _status(target: str, status: str) -> dict[str, Any]:
        return {
            "status": status,
            "target": target,
            "source": "Local authorized document",
            "source_url": "",
            "collected_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "raw": {},
            "stderr": "",
        }
