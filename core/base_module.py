"""Base interfaces and JSON helpers shared by OSINT modules."""

from __future__ import annotations

import json
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any


class OSINTModule(ABC):
    """Common interface for passive OSINT modules."""

    name: str

    @abstractmethod
    def validate(self, target: str) -> bool:
        """Return whether the target is valid for this module."""

    @abstractmethod
    def collect(self, target: str) -> dict[str, Any]:
        """Collect passive data for the target."""

    def normalize(self, raw_data: dict[str, Any]) -> dict[str, Any]:
        """Return the module data in the standard envelope."""
        return {
            "module": self.name,
            "raw": raw_data,
            "findings": [],
        }

    def write_json(self, path: str | Path, data: dict[str, Any]) -> Path:
        """Write JSON data and return the destination path."""
        destination = Path(path)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(
            json.dumps(data, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        return destination

    def read_json(self, path: str | Path) -> dict[str, Any]:
        """Read and decode a JSON object."""
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Expected a JSON object")
        return data
