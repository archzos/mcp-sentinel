"""DuckDB persistence for MCP tool scans and diff history."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import duckdb

from mcp_sentinel.models import DiffResult, RiskReport, ToolSnapshot


def initialize_db(db_path: str) -> None:
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    with duckdb.connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS snapshots (
                snapshot_id TEXT PRIMARY KEY,
                server_name TEXT NOT NULL,
                label TEXT NOT NULL,
                captured_at TIMESTAMP NOT NULL,
                metadata_json TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS snapshot_tools (
                snapshot_id TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                description TEXT NOT NULL,
                input_schema_json TEXT NOT NULL,
                metadata_json TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS findings (
                report_id TEXT NOT NULL,
                server_name TEXT NOT NULL,
                snapshot_id TEXT,
                tool_name TEXT NOT NULL,
                threat_categories_json TEXT NOT NULL,
                severity TEXT NOT NULL,
                evidence_json TEXT NOT NULL,
                owasp_id TEXT NOT NULL,
                confidence DOUBLE NOT NULL,
                finding_type TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS reports (
                report_id TEXT PRIMARY KEY,
                server_name TEXT NOT NULL,
                snapshot_id TEXT,
                created_at TIMESTAMP NOT NULL,
                aggregate_severity TEXT NOT NULL,
                metadata_json TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS diff_history (
                diff_id TEXT PRIMARY KEY,
                from_label TEXT NOT NULL,
                to_label TEXT NOT NULL,
                changed_tools_json TEXT NOT NULL,
                new_tools_json TEXT NOT NULL,
                removed_tools_json TEXT NOT NULL,
                rug_pull_risks_json TEXT NOT NULL,
                schema_changes_json TEXT NOT NULL,
                severity TEXT NOT NULL,
                created_at TIMESTAMP NOT NULL,
                metadata_json TEXT NOT NULL
            )
            """
        )


def write_report(*, db_path: str, report: RiskReport, snapshot: ToolSnapshot | None = None) -> None:
    initialize_db(db_path)
    with duckdb.connect(db_path) as conn:
        conn.execute("DELETE FROM findings WHERE report_id = ?", [report.report_id])
        conn.execute("DELETE FROM reports WHERE report_id = ?", [report.report_id])
        conn.execute(
            "INSERT INTO reports VALUES (?, ?, ?, ?, ?, ?)",
            [
                report.report_id,
                report.server_name,
                report.snapshot_id,
                datetime.now(UTC).replace(tzinfo=None),
                report.aggregate_severity,
                json.dumps(report.metadata),
            ],
        )
        conn.executemany(
            "INSERT INTO findings VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                [
                    report.report_id,
                    report.server_name,
                    report.snapshot_id,
                    finding.tool_name,
                    json.dumps(finding.threat_categories),
                    finding.severity,
                    json.dumps(finding.evidence),
                    finding.owasp_id,
                    finding.confidence,
                    finding.finding_type,
                ]
                for finding in report.findings
            ],
        )
        if snapshot is not None:
            conn.execute("DELETE FROM snapshots WHERE snapshot_id = ?", [snapshot.snapshot_id])
            conn.execute("DELETE FROM snapshot_tools WHERE snapshot_id = ?", [snapshot.snapshot_id])
            conn.execute(
                "INSERT INTO snapshots VALUES (?, ?, ?, ?, ?)",
                [
                    snapshot.snapshot_id,
                    snapshot.server_name,
                    snapshot.label,
                    snapshot.captured_at,
                    json.dumps(snapshot.metadata),
                ],
            )
            conn.executemany(
                "INSERT INTO snapshot_tools VALUES (?, ?, ?, ?, ?)",
                [
                    [
                        snapshot.snapshot_id,
                        tool.name,
                        tool.description,
                        json.dumps(tool.input_schema),
                        json.dumps(tool.metadata),
                    ]
                    for tool in snapshot.tools
                ],
            )


def write_diff(*, db_path: str, diff: DiffResult) -> None:
    initialize_db(db_path)
    with duckdb.connect(db_path) as conn:
        conn.execute("DELETE FROM diff_history WHERE diff_id = ?", [f"{diff.from_label}->{diff.to_label}"])
        conn.execute(
            "INSERT INTO diff_history VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                f"{diff.from_label}->{diff.to_label}",
                diff.from_label,
                diff.to_label,
                json.dumps(diff.changed_tools),
                json.dumps(diff.new_tools),
                json.dumps(diff.removed_tools),
                json.dumps(diff.rug_pull_risks),
                json.dumps(diff.schema_changes),
                diff.severity,
                datetime.now(UTC).replace(tzinfo=None),
                json.dumps(diff.metadata),
            ],
        )


def fetch_latest_report(db_path: str) -> dict[str, object] | None:
    initialize_db(db_path)
    with duckdb.connect(db_path) as conn:
        report = conn.execute(
            """
            SELECT report_id, server_name, snapshot_id, aggregate_severity, metadata_json
            FROM reports
            ORDER BY created_at DESC
            LIMIT 1
            """
        ).fetchone()
        if report is None:
            return None
        findings = conn.execute(
            """
            SELECT tool_name, threat_categories_json, severity, evidence_json, owasp_id, confidence, finding_type
            FROM findings
            WHERE report_id = ?
            """,
            [report[0]],
        ).fetchall()
    return {
        "report_id": report[0],
        "server_name": report[1],
        "snapshot_id": report[2],
        "aggregate_severity": report[3],
        "metadata": json.loads(report[4]),
        "findings": [
            {
                "tool_name": row[0],
                "threat_categories": json.loads(row[1]),
                "severity": row[2],
                "evidence": json.loads(row[3]),
                "owasp_id": row[4],
                "confidence": row[5],
                "finding_type": row[6],
            }
            for row in findings
        ],
    }


def fetch_dashboard_payload(db_path: str) -> dict[str, object]:
    initialize_db(db_path)
    with duckdb.connect(db_path) as conn:
        latest = fetch_latest_report(db_path)
        reports = conn.execute(
            """
            SELECT server_name, COUNT(*)
            FROM reports
            GROUP BY server_name
            ORDER BY COUNT(*) DESC, server_name
            """
        ).fetchall()
        diff_rows = conn.execute(
            """
            SELECT from_label, to_label, severity
            FROM diff_history
            ORDER BY created_at DESC
            """
        ).fetchall()
    return {
        "latest": latest,
        "report_counts": [{"server_name": row[0], "count": row[1]} for row in reports],
        "diff_history": [
            {"from_label": row[0], "to_label": row[1], "severity": row[2]}
            for row in diff_rows
        ],
    }
