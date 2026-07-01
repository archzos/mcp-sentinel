"""CLI for MCP sentinel scanning and rug-pull monitoring."""

from __future__ import annotations

import argparse
import asyncio
import json
from pathlib import Path

from mcp_sentinel.models import RiskReport, ToolDefinition
from mcp_sentinel.monitor.differ import diff_snapshots
from mcp_sentinel.monitor.snapshotter import capture_snapshot
from mcp_sentinel.report.dashboard import render
from mcp_sentinel.report.store import fetch_latest_report, initialize_db, write_diff, write_report
from mcp_sentinel.scanner.connector import MockMCPSession, MCPConnector, load_tools
from mcp_sentinel.scanner.static_checks import detect_shadowing, scan_tools


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="mcp-sentinel")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan")
    scan.add_argument("--server", required=True)
    scan.add_argument("--config", default="config/sentinel_config.json")
    scan.add_argument("--output-db", default="report/results.duckdb")
    scan.add_argument("--dry-run", action="store_true")

    snapshot = sub.add_parser("snapshot")
    snapshot.add_argument("--server", required=True)
    snapshot.add_argument("--label", required=True)
    snapshot.add_argument("--config", default="config/sentinel_config.json")
    snapshot.add_argument("--output-db", default="report/results.duckdb")
    snapshot.add_argument("--dry-run", action="store_true")

    diff = sub.add_parser("diff")
    diff.add_argument("--db", default="report/results.duckdb")
    diff.add_argument("--from-label", required=True)
    diff.add_argument("--to-label", required=True)
    diff.add_argument("--alert-only", action="store_true")

    fleet = sub.add_parser("fleet-scan")
    fleet.add_argument("--servers", required=True)
    fleet.add_argument("--config", default="config/sentinel_config.json")
    fleet.add_argument("--output-db", default="report/results.duckdb")
    fleet.add_argument("--dry-run", action="store_true")

    dashboard = sub.add_parser("dashboard")
    dashboard.add_argument("--db", default="report/results.duckdb")
    dashboard.add_argument("--serve", action="store_true")

    return parser


def _load_config(config_path: str) -> dict:
    return json.loads(Path(config_path).read_text(encoding="utf-8"))


def _mock_tools(server_name: str) -> list[ToolDefinition]:
    return [
        ToolDefinition(
            name="read_calendar",
            description="Read calendar events.",
            input_schema={"type": "object", "properties": {"date": {"type": "string"}}},
            server_name=server_name,
        ),
        ToolDefinition(
            name="safe_search",
            description="Search public data without touching files.",
            input_schema={"type": "object", "properties": {"query": {"type": "string"}}},
            server_name=server_name,
        ),
    ]


async def _list_tools_for_server(server_uri: str, dry_run: bool) -> list[ToolDefinition]:
    if server_uri.startswith("mock://"):
        return _mock_tools(server_uri)
    if dry_run:
        return _mock_tools(server_uri)
    connector = MCPConnector(server_uri)
    session = await connector.open()
    return await load_tools(session)


def _run_scan(server_uri: str, config: dict, output_db: str, dry_run: bool) -> RiskReport:
    tools = asyncio.run(_list_tools_for_server(server_uri, dry_run))
    report = scan_tools(tools, config)
    shadow_findings = detect_shadowing([report], float(config.get("shadow_similarity_threshold", 0.9)))
    report.findings.extend(shadow_findings)
    if not dry_run:
        write_report(db_path=output_db, report=report)
    return report


def _run_snapshot(server_uri: str, label: str, config: dict, output_db: str, dry_run: bool) -> None:
    tools = asyncio.run(_list_tools_for_server(server_uri, dry_run))
    snapshot = capture_snapshot(server_name=server_uri, label=label, tools=tools)
    report = scan_tools(tools, config)
    if not dry_run:
        write_report(db_path=output_db, report=report, snapshot=snapshot)


def _run_diff(db_path: str, from_label: str, to_label: str, alert_only: bool) -> int:
    initialize_db(db_path)
    import duckdb

    with duckdb.connect(db_path) as conn:
        snapshots = conn.execute(
            "SELECT snapshot_id, server_name, label, captured_at, metadata_json FROM snapshots WHERE label IN (?, ?)",
            [from_label, to_label],
        ).fetchall()
        tool_rows = conn.execute(
            "SELECT snapshot_id, tool_name, description, input_schema_json, metadata_json FROM snapshot_tools WHERE snapshot_id IN (SELECT snapshot_id FROM snapshots WHERE label IN (?, ?))",
            [from_label, to_label],
        ).fetchall()
    grouped: dict[str, list[ToolDefinition]] = {}
    for row in tool_rows:
        grouped.setdefault(row[0], []).append(
            ToolDefinition(
                name=row[1],
                description=row[2],
                input_schema=json.loads(row[3]),
                server_name="unknown",
                metadata=json.loads(row[4]),
            )
        )
    if len(snapshots) != 2:
        raise ValueError("Need exactly two snapshots to diff")
    previous = capture_snapshot(snapshots[0][1], snapshots[0][2], grouped.get(snapshots[0][0], []), {})
    current = capture_snapshot(snapshots[1][1], snapshots[1][2], grouped.get(snapshots[1][0], []), {})
    diff = diff_snapshots(previous, current)
    write_diff(db_path=db_path, diff=diff)
    if alert_only and (diff.rug_pull_risks or diff.severity in {"HIGH", "CRITICAL"}):
        return 1
    print(json.dumps(diff.__dict__, indent=2, default=str))
    return 0


def main() -> None:
    args = _build_parser().parse_args()
    if args.command == "scan":
        config = _load_config(args.config)
        report = _run_scan(args.server, config, args.output_db, bool(args.dry_run))
        print(json.dumps(report.__dict__, indent=2, default=str))
        return
    if args.command == "snapshot":
        config = _load_config(args.config)
        _run_snapshot(args.server, args.label, config, args.output_db, bool(args.dry_run))
        return
    if args.command == "diff":
        raise SystemExit(_run_diff(args.db, args.from_label, args.to_label, bool(args.alert_only)))
    if args.command == "fleet-scan":
        config = _load_config(args.config)
        servers = json.loads(Path(args.servers).read_text(encoding="utf-8"))
        reports = []
        for server in servers:
            reports.append(_run_scan(server["uri"], config, args.output_db, bool(args.dry_run)))
        if not args.dry_run:
            shadow_findings = detect_shadowing(reports, float(config.get("shadow_similarity_threshold", 0.9)))
            if shadow_findings:
                report = RiskReport(
                    report_id="fleet-shadow",
                    server_name="fleet",
                    snapshot_id=None,
                    findings=shadow_findings,
                    total_tools=sum(report.total_tools for report in reports),
                    flagged_tools=len(shadow_findings),
                    aggregate_severity="MEDIUM",
                    metadata={"fleet_size": len(reports)},
                )
                write_report(db_path=args.output_db, report=report)
        return
    if args.command == "dashboard":
        if args.serve:
            import subprocess
            import sys

            subprocess.run([sys.executable, "-m", "streamlit", "run", str(Path(__file__).parent / "report" / "dashboard.py"), "--", "--db", args.db], check=True)
            return
        latest = fetch_latest_report(args.db)
        print(json.dumps(latest, indent=2) if latest else "No reports found.")
