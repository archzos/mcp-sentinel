"""Batch scan a small mock fleet."""

import json

from mcp_sentinel.cli import _load_config, _run_scan


def main() -> None:
    config = _load_config("config/sentinel_config.json")
    for uri in ["mock://demo-a", "mock://demo-b"]:
        report = _run_scan(uri, config, "/tmp/mcp-sentinel.duckdb", dry_run=True)
        print(json.dumps(report.__dict__, indent=2, default=str))


if __name__ == "__main__":
    main()
