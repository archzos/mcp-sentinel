"""Core models for MCP tool scanning and diffing."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


@dataclass(slots=True)
class ToolDefinition:
    name: str
    description: str
    input_schema: dict[str, Any]
    server_name: str
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class ToolSnapshot:
    snapshot_id: str
    server_name: str
    label: str
    captured_at: datetime
    tools: list[ToolDefinition]
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class ScanFinding:
    tool_name: str
    server_name: str
    threat_categories: list[str]
    severity: str
    evidence: list[str]
    owasp_id: str
    tool_description: str = ""
    confidence: float = 0.0
    finding_type: str = "STATIC"


@dataclass(slots=True)
class RiskReport:
    report_id: str
    server_name: str
    snapshot_id: str | None
    findings: list[ScanFinding]
    total_tools: int
    flagged_tools: int
    aggregate_severity: str
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class DiffResult:
    from_label: str
    to_label: str
    changed_tools: list[str]
    new_tools: list[str]
    removed_tools: list[str]
    rug_pull_risks: list[str]
    schema_changes: list[str]
    severity: str
    metadata: dict[str, Any] = field(default_factory=dict)
