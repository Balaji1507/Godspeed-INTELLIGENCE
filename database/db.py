"""SQLite persistence for investigations, findings, and evidence."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any


class InvestigationDatabase:
    def __init__(self, database_path: str | Path) -> None:
        self.database_path = Path(database_path)
        self.database_path.parent.mkdir(parents=True, exist_ok=True)

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.database_path)
        connection.row_factory = sqlite3.Row
        return connection

    def initialize(self) -> None:
        with self._connect() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS investigations (
                    id TEXT PRIMARY KEY,
                    target TEXT NOT NULL,
                    target_type TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    status TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    investigation_id TEXT NOT NULL,
                    finding_json TEXT NOT NULL,
                    FOREIGN KEY (investigation_id)
                        REFERENCES investigations(id)
                );
                CREATE TABLE IF NOT EXISTS evidence (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    investigation_id TEXT NOT NULL,
                    evidence_json TEXT NOT NULL,
                    FOREIGN KEY (investigation_id)
                        REFERENCES investigations(id)
                );
                """
            )

    def create_investigation(
        self,
        investigation_id: str,
        target: str,
        target_type: str,
        created_at: str,
        status: str = "completed",
    ) -> None:
        with self._connect() as connection:
            connection.execute(
                """
                INSERT OR REPLACE INTO investigations
                    (id, target, target_type, created_at, status)
                VALUES (?, ?, ?, ?, ?)
                """,
                (investigation_id, target, target_type, created_at, status),
            )

    def store_findings(
        self,
        investigation_id: str,
        findings: list[dict[str, Any]],
    ) -> None:
        with self._connect() as connection:
            for finding in findings:
                connection.execute(
                    "INSERT INTO findings (investigation_id, finding_json) VALUES (?, ?)",
                    (investigation_id, json.dumps(finding, ensure_ascii=False)),
                )

    def store_evidence(
        self,
        investigation_id: str,
        evidence_records: list[dict[str, Any]],
    ) -> None:
        with self._connect() as connection:
            for record in evidence_records:
                connection.execute(
                    "INSERT INTO evidence (investigation_id, evidence_json) VALUES (?, ?)",
                    (investigation_id, json.dumps(record, ensure_ascii=False)),
                )

    def list_investigations(self) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM investigations ORDER BY created_at DESC"
            ).fetchall()
            return [dict(row) for row in rows]

    def get_investigation(self, investigation_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            investigation = connection.execute(
                "SELECT * FROM investigations WHERE id = ?",
                (investigation_id,),
            ).fetchone()
            if investigation is None:
                return None
            findings = [
                json.loads(row["finding_json"])
                for row in connection.execute(
                    "SELECT finding_json FROM findings WHERE investigation_id = ?",
                    (investigation_id,),
                )
            ]
            evidence = [
                json.loads(row["evidence_json"])
                for row in connection.execute(
                    "SELECT evidence_json FROM evidence WHERE investigation_id = ?",
                    (investigation_id,),
                )
            ]
            return {
                "investigation": dict(investigation),
                "findings": findings,
                "evidence": evidence,
            }
