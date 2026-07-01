"""Snapshot MCP tool definitions at a point in time."""

from __future__ import annotations

from datetime import UTC, datetime

from mcp_sentinel.models import ToolDefinition, ToolSnapshot


def capture_snapshot(server_name: str, label: str, tools: list[ToolDefinition], metadata: dict | None = None) -> ToolSnapshot:
    return ToolSnapshot(
        snapshot_id=f"{server_name}:{label}",
        server_name=server_name,
        label=label,
        captured_at=datetime.now(UTC).replace(tzinfo=None),
        tools=tools,
        metadata=metadata or {},
    )
