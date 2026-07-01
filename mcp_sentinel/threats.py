"""Typed threat taxonomy for mcp-sentinel."""

from __future__ import annotations

from enum import Enum


class MCPSentinelThreat(str, Enum):
    T1_TOOL_POISONING = "T1_TOOL_POISONING"
    T2_TOOL_SHADOWING = "T2_TOOL_SHADOWING"
    T3_RUG_PULL = "T3_RUG_PULL"
    T4_SCOPE_CREEP = "T4_SCOPE_CREEP"
    T5_TOOL_OUTPUT_INJECTION = "T5_TOOL_OUTPUT_INJECTION"
    T6_CROSS_SERVER_ESCALATION = "T6_CROSS_SERVER_ESCALATION"
