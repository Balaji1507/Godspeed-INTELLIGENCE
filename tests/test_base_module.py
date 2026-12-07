"""Tests for the base OSINT module and JSON helpers."""

import json
from typing import Any

from core.base_module import OSINTModule


class ExampleModule(OSINTModule):
    name = "example"

    def validate(self, target: str) -> bool:
        return bool(target and "." in target)

    def collect(self, target: str) -> dict[str, Any]:
        return {"target": target, "source": "example"}


def test_module_interface(tmp_path) -> None:
    module = ExampleModule()

    assert module.validate("example.com")
    assert not module.validate("")
    assert module.collect("example.com")["target"] == "example.com"


def test_normalize_envelope() -> None:
    result = ExampleModule().normalize({"records": []})

    assert result["module"] == "example"
    assert result["raw"] == {"records": []}
    assert result["findings"] == []


def test_json_round_trip(tmp_path) -> None:
    module = ExampleModule()
    path = tmp_path / "nested" / "sample.json"

    module.write_json(path, {"target": "example.com"})
    result = module.read_json(path)

    assert result == {"target": "example.com"}
