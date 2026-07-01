"""MCP connection layer for enumerating tool definitions."""

from __future__ import annotations

from dataclasses import asdict
from typing import Any, Protocol

from mcp_sentinel.models import ToolDefinition


class ToolListSession(Protocol):
    async def list_tools(self) -> list[dict[str, Any]]:
        ...

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> Any:
        ...


class MockMCPSession:
    """Deterministic in-memory MCP session for tests and dry-runs."""

    def __init__(self, tools: list[ToolDefinition]) -> None:
        self._tools = tools

    async def list_tools(self) -> list[dict[str, Any]]:
        return [asdict(tool) for tool in self._tools]

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> Any:
        return {"name": name, "arguments": arguments}


class MCPConnector:
    """Wrapper around the official MCP SDK when available."""

    def __init__(self, server_uri: str, session_factory: Any | None = None) -> None:
        self.server_uri = server_uri
        self.session_factory = session_factory

    async def open(self) -> ToolListSession:
        if self.session_factory is not None:
            return await self.session_factory(self.server_uri)
        try:
            from mcp.client.session import ClientSession  # type: ignore
        except ImportError as exc:  # pragma: no cover
            raise NotImplementedError("mcp SDK is not installed") from exc
        raise NotImplementedError("SDK transport wiring is reserved for a real MCP transport")


async def load_tools(session: ToolListSession) -> list[ToolDefinition]:
    tools = []
    for item in await session.list_tools():
        tools.append(
            ToolDefinition(
                name=str(item.get("name", "")),
                description=str(item.get("description", "")),
                input_schema=dict(item.get("inputSchema", item.get("input_schema", {}))),
                server_name=str(item.get("server_name", item.get("server", "unknown"))),
                metadata={k: v for k, v in item.items() if k not in {"name", "description", "inputSchema", "input_schema", "server_name", "server"}},
            )
        )
    return tools
