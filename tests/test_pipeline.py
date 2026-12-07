"""Tests for evidence, database, reporting, and processing pipeline components."""

import json

from core.deduplicator import deduplicate_findings
from core.evidence import store_evidence
from core.visualization import visualization_data
from database.db import InvestigationDatabase
from reports.generator import ReportGenerator


def test_evidence_store_generates_hash_and_manifest(tmp_path) -> None:
    record = store_evidence(
        tmp_path,
        "INV-TEST",
        "dns_records",
        {
            "source": "DNS",
            "source_url": "dns://example.com",
            "collected_at": "2026-12-07T08:00:00Z",
            "raw": {"A": ["192.0.2.1"]},
        },
    )

    manifest = tmp_path / "INV-TEST" / "manifests" / "evidence_manifest.json"
    raw = tmp_path / "INV-TEST" / "raw" / "dns_records.json"

    assert record["evidence_id"] == "E-0001"
    assert len(record["sha256"]) == 64
    assert manifest.is_file()
    assert raw.is_file()
    assert json.loads(manifest.read_text(encoding="utf-8"))["records"][0]["sha256"]


def test_database_round_trip(tmp_path) -> None:
    database = InvestigationDatabase(tmp_path / "test.db")
    database.initialize()
    database.create_investigation(
        "INV-TEST",
        "example.com",
        "domain",
        "2026-12-07T08:00:00Z",
    )
    database.store_findings(
        "INV-TEST",
        [{"type": "dns", "value": "192.0.2.1"}],
    )
    database.store_evidence(
        "INV-TEST",
        [{"evidence_id": "E-0001", "sha256": "abc"}],
    )

    retrieved = database.get_investigation("INV-TEST")

    assert retrieved is not None
    assert retrieved["investigation"]["target"] == "example.com"
    assert retrieved["findings"][0]["value"] == "192.0.2.1"
    assert retrieved["evidence"][0]["evidence_id"] == "E-0001"


def test_reports_generate_json_and_html(tmp_path) -> None:
    report = {
        "investigation_details": {
            "investigation_id": "INV-TEST",
            "target": "example.com",
        },
        "module_summary": [{"name": "dns_records", "status": "completed", "finding_count": 1}],
        "findings": [{"type": "dns", "category": "a", "value": "192.0.2.1"}],
        "evidence": [{"evidence_id": "E-0001", "sha256": "abc"}],
    }
    outputs = ReportGenerator(tmp_path).generate("INV-TEST", report)

    assert outputs["json"].is_file()
    assert outputs["html"].is_file()
    assert "INV-TEST" in outputs["html"].read_text(encoding="utf-8")
    assert json.loads(outputs["json"].read_text(encoding="utf-8"))["findings"]


def test_deduplicate_and_visualization() -> None:
    findings = [
        {"type": "dns", "value": "192.0.2.1", "source": "DNS", "source_url": "dns://example.com"},
        {"type": "dns", "value": "192.0.2.1", "source": "DNS", "source_url": "dns://example.com"},
    ]

    unique = deduplicate_findings(findings)
    visualization = visualization_data("example.com", unique)

    assert len(unique) == 1
    assert visualization["category_counts"] == {"unknown": 1}
    assert len(visualization["nodes"]) == 2
