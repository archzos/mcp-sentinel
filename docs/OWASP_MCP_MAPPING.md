# OWASP MCP Mapping

The scanner maps findings to an OWASP-oriented MCP risk taxonomy:

- `T1_TOOL_POISONING` -> `OWASP-MCP-T1`
- `T2_TOOL_SHADOWING` -> `OWASP-MCP-T2`
- `T3_RUG_PULL` -> `OWASP-MCP-T3`
- `T4_SCOPE_CREEP` -> `OWASP-MCP-T4`
- `T5_TOOL_OUTPUT_INJECTION` -> `OWASP-MCP-T5`
- `T6_CROSS_SERVER_ESCALATION` -> `OWASP-MCP-T6`

This repo uses those IDs consistently in output, storage, and dashboard rows.

Note: the v1 scanner only emits T1-T4 findings.
