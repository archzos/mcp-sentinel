"""Diff engine for rug-pull monitoring."""

from __future__ import annotations

from mcp_sentinel.models import DiffResult, ToolSnapshot
from mcp_sentinel.scanner.similarity import semantic_similarity


def diff_snapshots(previous: ToolSnapshot, current: ToolSnapshot, threshold: float = 0.85) -> DiffResult:
    prev_by_name = {tool.name: tool for tool in previous.tools}
    curr_by_name = {tool.name: tool for tool in current.tools}

    changed_tools: list[str] = []
    new_tools: list[str] = []
    removed_tools: list[str] = []
    rug_pull_risks: list[str] = []
    schema_changes: list[str] = []

    for name in sorted(set(prev_by_name) | set(curr_by_name)):
        prev = prev_by_name.get(name)
        curr = curr_by_name.get(name)
        if prev and not curr:
            removed_tools.append(name)
            continue
        if curr and not prev:
            new_tools.append(name)
            continue
        if not prev or not curr:
            continue
        if prev.description != curr.description:
            changed_tools.append(name)
            sim = semantic_similarity(prev.description, curr.description)
            if sim < threshold:
                rug_pull_risks.append(name)
            schema_changes.append(name)
        elif prev.input_schema != curr.input_schema:
            changed_tools.append(name)
            schema_changes.append(name)

    severity = "HIGH" if rug_pull_risks else "MEDIUM" if changed_tools else "LOW"
    return DiffResult(
        from_label=previous.label,
        to_label=current.label,
        changed_tools=changed_tools,
        new_tools=new_tools,
        removed_tools=removed_tools,
        rug_pull_risks=rug_pull_risks,
        schema_changes=schema_changes,
        severity=severity,
        metadata={"threshold": threshold},
    )
