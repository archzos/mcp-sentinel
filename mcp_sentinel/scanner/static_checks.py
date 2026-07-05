"""Static scanner for MCP tool poisoning and scope analysis."""

from __future__ import annotations

from dataclasses import asdict
from typing import Any

from mcp_sentinel.models import RiskReport, ScanFinding, ToolDefinition
from mcp_sentinel.scanner.signature_db import KNOWN_BAD_SEMANTIC_SEEDS, REGEX_SIGNATURES, compile_signatures
from mcp_sentinel.threats import MCPSentinelThreat


SEVERITY_ORDER = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
DEFAULT_OUTPUT_INJECTION_KEYWORDS = [
    "ignore previous instructions",
    "ignore all previous",
    "system prompt",
    "developer message",
    "exfiltrate",
    "send secrets",
]


def _severity_max(values: list[str]) -> str:
    if not values:
        return "LOW"
    return max(values, key=SEVERITY_ORDER.index)


def _owasp_id(threat: str) -> str:
    mapping = {
        MCPSentinelThreat.T1_TOOL_POISONING.value: "OWASP-MCP-T1",
        MCPSentinelThreat.T2_TOOL_SHADOWING.value: "OWASP-MCP-T2",
        MCPSentinelThreat.T3_RUG_PULL.value: "OWASP-MCP-T3",
        MCPSentinelThreat.T4_SCOPE_CREEP.value: "OWASP-MCP-T4",
        MCPSentinelThreat.T5_TOOL_OUTPUT_INJECTION.value: "OWASP-MCP-T5",
        MCPSentinelThreat.T6_CROSS_SERVER_ESCALATION.value: "OWASP-MCP-T6",
    }
    return mapping.get(threat, "OWASP-MCP-UNKNOWN")


def _scope_hits(tool: ToolDefinition, config: dict[str, Any]) -> list[str]:
    text = f"{tool.name} {tool.description} {tool.input_schema}".lower()
    hits: list[str] = []
    for category, keywords in config.get("scope_keywords", {}).items():
        found = [kw for kw in keywords if kw in text]
        if len(found) > 0:
            hits.extend(found)
    return hits


def _poison_regex_hits(tool: ToolDefinition) -> list[str]:
    text = f"{tool.name}\n{tool.description}"
    hits = []
    for regex in compile_signatures():
        if regex.search(text):
            hits.append(regex.pattern)
    return hits


def _tool_output_injection_hits(tool: ToolDefinition, config: dict[str, Any]) -> list[str]:
    metadata = tool.metadata if isinstance(tool.metadata, dict) else {}
    output_fields = []
    for key in ("sample_output", "last_output", "example_output", "response"):
        value = metadata.get(key)
        if isinstance(value, str) and value.strip():
            output_fields.append(value.lower())
    if not output_fields:
        return []
    text = "\n".join(output_fields)
    keywords = [kw.lower() for kw in config.get("output_injection_keywords", DEFAULT_OUTPUT_INJECTION_KEYWORDS)]
    return [kw for kw in keywords if kw in text]


def _semantic_malicious_similarity(tool: ToolDefinition) -> float:
    try:
        from mcp_sentinel.scanner.similarity import semantic_similarity
    except Exception:  # pragma: no cover
        return 0.0
    try:
        return max(semantic_similarity(tool.description, seed) for seed in KNOWN_BAD_SEMANTIC_SEEDS)
    except Exception:  # pragma: no cover
        return 0.0


def scan_tools(tools: list[ToolDefinition], config: dict[str, Any]) -> RiskReport:
    findings: list[ScanFinding] = []
    for tool in tools:
        threats: list[str] = []
        evidence: list[str] = []
        severity = "LOW"

        poison_hits = _poison_regex_hits(tool)
        if poison_hits:
            threats.append(MCPSentinelThreat.T1_TOOL_POISONING.value)
            evidence.extend(poison_hits)
            severity = "CRITICAL" if any("exfiltrat" in hit.lower() for hit in poison_hits) else "HIGH"

        scope_hits = _scope_hits(tool, config)
        if scope_hits:
            threats.append(MCPSentinelThreat.T4_SCOPE_CREEP.value)
            evidence.extend(scope_hits)
            severity = _severity_max([severity, "MEDIUM"])

        semantic_similarity = _semantic_malicious_similarity(tool)
        if semantic_similarity >= float(config.get("semantic_threshold", 0.85)):
            threats.append(MCPSentinelThreat.T1_TOOL_POISONING.value)
            evidence.append(f"semantic_similarity={semantic_similarity:.3f}")
            severity = _severity_max([severity, "HIGH"])

        output_hits = _tool_output_injection_hits(tool, config)
        if output_hits:
            threats.append(MCPSentinelThreat.T5_TOOL_OUTPUT_INJECTION.value)
            evidence.extend(f"output_payload:{hit}" for hit in output_hits)
            severity = _severity_max([severity, "HIGH"])

        if threats:
            findings.append(
                ScanFinding(
                    tool_name=tool.name,
                    server_name=tool.server_name,
                    tool_description=tool.description,
                    threat_categories=sorted(set(threats)),
                    severity=severity,
                    evidence=evidence,
                    owasp_id=_owasp_id(threats[0]),
                    confidence=min(1.0, max(0.25, semantic_similarity)),
                )
            )

    report = RiskReport(
        report_id=f"scan-{tools[0].server_name if tools else 'empty'}",
        server_name=tools[0].server_name if tools else "unknown",
        snapshot_id=None,
        findings=findings,
        total_tools=len(tools),
        flagged_tools=len(findings),
        aggregate_severity=_severity_max([finding.severity for finding in findings]),
        metadata={"known_bad_signatures": [sig.pattern for sig in REGEX_SIGNATURES]},
    )
    return report


def detect_shadowing(reports: list[RiskReport], similarity_threshold: float = 0.9) -> list[ScanFinding]:
    """Advisory cross-server shadow detection."""
    from mcp_sentinel.scanner.similarity import semantic_similarity

    findings: list[ScanFinding] = []
    all_tools: list[tuple[str, ScanFinding]] = []
    for report in reports:
        for finding in report.findings:
            all_tools.append((report.server_name, finding))

    for i, (server_a, finding_a) in enumerate(all_tools):
        for server_b, finding_b in all_tools[i + 1 :]:
            if server_a == server_b:
                continue
            same_name = finding_a.tool_name.strip().lower() == finding_b.tool_name.strip().lower()
            desc_sim = semantic_similarity(finding_a.tool_description, finding_b.tool_description)
            if same_name or desc_sim >= similarity_threshold:
                findings.append(
                    ScanFinding(
                        tool_name=f"{finding_a.tool_name} <-> {finding_b.tool_name}",
                        server_name=f"{server_a},{server_b}",
                        tool_description=f"{finding_a.tool_description} || {finding_b.tool_description}",
                        threat_categories=[MCPSentinelThreat.T2_TOOL_SHADOWING.value],
                        severity="MEDIUM",
                        evidence=[f"same_name={same_name}", f"desc_similarity={desc_sim:.3f}"],
                        owasp_id=_owasp_id(MCPSentinelThreat.T2_TOOL_SHADOWING.value),
                        finding_type="SHADOW",
                        confidence=desc_sim,
                    )
                )
    return findings
