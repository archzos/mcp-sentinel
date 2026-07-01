"""Run the snapshot and diff flow using mock tool data."""

from mcp_sentinel.cli import _load_config, _run_snapshot, _run_diff


def main() -> None:
    config = _load_config("config/sentinel_config.json")
    _run_snapshot("mock://demo", "production-v1", config, "/tmp/mcp-sentinel.duckdb", dry_run=True)
    _run_snapshot("mock://demo", "production-v2", config, "/tmp/mcp-sentinel.duckdb", dry_run=True)
    raise SystemExit(_run_diff("/tmp/mcp-sentinel.duckdb", "production-v1", "production-v2", alert_only=False))


if __name__ == "__main__":
    main()
