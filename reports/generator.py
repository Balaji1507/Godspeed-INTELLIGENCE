"""JSON and HTML report generation with optional PDF export."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any


class ReportGenerator:
    def __init__(self, output_dir: str | Path) -> None:
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def generate(
        self,
        investigation_id: str,
        report: dict[str, Any],
        generate_pdf: bool = False,
    ) -> dict[str, Path]:
        json_path = self.output_dir / f"{investigation_id}.json"
        html_path = self.output_dir / f"{investigation_id}.html"

        json_path.write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        html_path.write_text(
            self._html_report(report),
            encoding="utf-8",
        )

        outputs = {"json": json_path, "html": html_path}
        if generate_pdf:
            try:
                from weasyprint import HTML

                pdf_path = self.output_dir / f"{investigation_id}.pdf"
                HTML(string=self._html_report(report)).write_pdf(str(pdf_path))
                outputs["pdf"] = pdf_path
            except (ImportError, OSError) as exc:
                report.setdefault("warnings", []).append(
                    f"PDF export unavailable: {exc}"
                )
                json_path.write_text(
                    json.dumps(report, indent=2, ensure_ascii=False) + "\n",
                    encoding="utf-8",
                )
        return outputs

    @staticmethod
    def _html_report(report: dict[str, Any]) -> str:
        def escape(value: Any) -> str:
            return html.escape(str(value))

        details = report.get("investigation_details", {})
        findings = report.get("findings", [])
        evidence = report.get("evidence", [])
        modules = report.get("module_summary", [])

        finding_rows = "".join(
            "<tr>"
            f"<td>{escape(item.get('type', ''))}</td>"
            f"<td>{escape(item.get('category', ''))}</td>"
            f"<td>{escape(item.get('value', ''))}</td>"
            f"<td>{escape(item.get('source', ''))}</td>"
            f"<td>{escape(item.get('source_url', ''))}</td>"
            f"<td>{escape(item.get('verification_status', 'unverified'))}</td>"
            "</tr>"
            for item in findings
        )
        evidence_rows = "".join(
            "<tr>"
            f"<td>{escape(item.get('evidence_id', ''))}</td>"
            f"<td>{escape(item.get('module', ''))}</td>"
            f"<td>{escape(item.get('source_url', ''))}</td>"
            f"<td>{escape(item.get('collected_at', ''))}</td>"
            f"<td>{escape(item.get('sha256', ''))}</td>"
            "</tr>"
            for item in evidence
        )
        module_rows = "".join(
            "<tr>"
            f"<td>{escape(item.get('name', ''))}</td>"
            f"<td>{escape(item.get('status', ''))}</td>"
            f"<td>{escape(item.get('finding_count', 0))}</td>"
            "</tr>"
            for item in modules
        )

        return (
            "<!doctype html><html><head><meta charset=\"utf-8\">"
            "<title>MASTER OSINT Passive Collection Report</title>"
            "<style>body{font-family:Arial;margin:32px}"
            "table{border-collapse:collapse;width:100%;margin-bottom:24px}"
            "th,td{border:1px solid #bbb;padding:6px;text-align:left}"
            "th{background:#eee}</style></head><body>"
            "<h1>Passive OSINT Collection Report</h1>"
            f"<p><strong>Investigation:</strong> {escape(details.get('investigation_id', ''))}</p>"
            f"<p><strong>Target:</strong> {escape(details.get('target', ''))}</p>"
            f"<p><strong>Scope:</strong> {escape(details.get('collection_scope', 'Passive public sources'))}</p>"
            "<h2>Module Summary</h2>"
            "<table><tr><th>Module</th><th>Status</th><th>Findings</th></tr>"
            f"{module_rows}</table>"
            "<h2>Collected Findings</h2>"
            "<table><tr><th>Type</th><th>Category</th><th>Value</th>"
            "<th>Source</th><th>Source URL</th><th>Status</th></tr>"
            f"{finding_rows}</table>"
            "<h2>Evidence Register</h2>"
            "<table><tr><th>Evidence ID</th><th>Module</th><th>Source URL</th>"
            "<th>Collected</th><th>SHA256</th></tr>"
            f"{evidence_rows}</table>"
            "<p>No AI-generated interpretation or recommendations are included.</p>"
            "</body></html>"
        )
