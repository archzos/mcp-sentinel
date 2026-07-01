# Threat Model

`mcp-sentinel` v1 covers the following MCP threat classes:

## T1 Tool Poisoning

Malicious instructions embedded in tool descriptions.

## T2 Tool Shadowing

Different servers expose tools with the same or highly similar names and
descriptions, causing the wrong tool to be selected.

## T3 Rug Pull

Tool descriptions or schemas change after initial vetting.

## T4 Scope Creep / Over-Privilege

Tool descriptions claim access beyond what the tool should reasonably need.

## T5 Prompt Injection via Tool Output

Runtime output injection. Out of scope for v1.

## T6 Cross-Server Escalation

Cross-server graph abuse. Out of scope for v1.

## V1 Boundaries

- Static scan covers T1 and T4.
- Fleet scan advisory covers T2.
- Diff monitor covers T3.
- T5 and T6 are extension items.
