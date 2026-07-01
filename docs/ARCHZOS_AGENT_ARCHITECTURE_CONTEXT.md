# ArchzOS Agent Architecture Context

`mcp-sentinel` is the MCP watchdog layer for archzOS-connected apps.

## 1) Why this repo exists

MCP tool descriptions are untrusted input. This repo scans them and tracks how
they change over time.

## 2) Where it fits

- `trifecta-guard`: runtime security enforcement.
- `rewardhack-probe`: reward-hacking demos and probes.
- `mast-doctor`: multi-agent failure diagnosis.
- `mcp-sentinel`: MCP tool-poisoning and rug-pull watchdog.

## 3) Boundary

This repo is standalone security tooling. It is not a current production
dependency of archzOS apps; the fit is intentional and forward-looking.
