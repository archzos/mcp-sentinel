# mcp-sentinel

[![CI](https://github.com/archzos/mcp-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/archzos/mcp-sentinel/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](./LICENSE)
[![Python](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)

`mcp-sentinel` is a production-oriented watchdog for MCP servers.

It has two core jobs:

1. statically scan tool descriptions and schemas for tool-poisoning and
   supply-chain risk;
2. snapshot tool definitions over time and flag rug-pull style drift.

This is a security scanner, not a general MCP client. Tool descriptions must
be treated as untrusted input.

## What it covers in v1

- T1 tool poisoning
- T2 tool shadowing
- T3 rug-pull drift
- T4 scope creep / over-privilege

## Out of scope for v1

- T5 prompt injection via tool output
- T6 cross-server escalation

## Open-source boundary

- Standalone security tooling, not an archzOS runtime dependency.
- Not affiliated with Anthropic, NSA/CISA, OWASP, or Invariant Labs.

## Install

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e .[dev]
```

## Quick start

```bash
mcp-sentinel scan --server mock://demo --config config/sentinel_config.json --output-db report/results.duckdb --dry-run
```

## References

- MCP specification security guidance
- MCP-38 taxonomy
- Mind Your Server
- MCP at First Glance
- NSA/CISA MCP security guidance
- OWASP MCP Top 10

## Status

Day-1 scaffold: connector, static scan, signature database, DuckDB persistence,
CLI, and tests.
