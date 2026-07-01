"""Run a single-server static scan against a mock MCP server."""

import json

from mcp_sentinel.cli import _run_scan, _load_config


def main() -> None:
    config = _load_config("config/sentinel_config.json")
    report = _run_scan("mock://demo", config, "/tmp/mcp-sentinel.duckdb", dry_run=True)
    print(json.dumps(report.__dict__, indent=2, default=str))


if __name__ == "__main__":
    main()
