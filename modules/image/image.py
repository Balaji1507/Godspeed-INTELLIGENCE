"""Authorized public image metadata and dimension collection."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from PIL import Image
from PIL.ExifTags import TAGS

from core.base_module import OSINTModule


class ImageMetadataModule(OSINTModule):
    name = "image_metadata"

    def validate(self, target: str) -> bool:
        return Path(target).is_file()

    def collect(self, target: str) -> dict[str, Any]:
        path = Path(target)
        if not path.is_file():
            return self._status(target, "file_not_found")
        try:
            with Image.open(path) as image:
                raw = {
                    "file_name": path.name,
                    "file_size": path.stat().st_size,
                    "format": image.format,
                    "width": image.width,
                    "height": image.height,
                }
                exif = image.getexif()
                raw["exif"] = {
                    TAGS.get(tag_id, str(tag_id)): str(value)
                    for tag_id, value in exif.items()
                }
        except (OSError, ValueError) as exc:
            return self._status(target, "invalid_image", str(exc))

        return {
            "status": "completed",
            "target": str(path),
            "source": "Local authorized image",
            "source_url": path.resolve().as_uri(),
            "collected_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "raw": raw,
            "stderr": "",
        }

    def normalize(self, raw_data: dict[str, Any]) -> dict[str, Any]:
        raw = raw_data.get("raw", {})
        findings = []
        if isinstance(raw, dict):
            for key, value in raw.items():
                if key == "exif" and isinstance(value, dict):
                    for exif_key, exif_value in value.items():
                        findings.append(
                            {
                                "type": "image_metadata",
                                "category": "exif",
                                "value": exif_value,
                                "metadata_key": exif_key,
                                "source": "Local authorized image",
                                "source_url": raw_data.get("source_url"),
                                "collected_at": raw_data.get("collected_at"),
                                "verification_status": "unverified",
                            }
                        )
                elif key in ("format", "width", "height", "file_size"):
                    findings.append(
                        {
                            "type": "image_metadata",
                            "category": "image_properties",
                            "value": str(value),
                            "metadata_key": key,
                            "source": "Local authorized image",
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
    def _status(target: str, status: str, error: str = "") -> dict[str, Any]:
        return {
            "status": status,
            "target": target,
            "source": "Local authorized image",
            "source_url": "",
            "collected_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "raw": {},
            "stderr": error,
        }
