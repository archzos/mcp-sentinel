# Contributing to mcp-sentinel

This project is a security tool, so changes should prioritize correctness and
auditability.

## Development setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e .[dev]
pytest
```

## Workflow

1. Branch from `main`.
2. Keep changes focused.
3. Add or update tests.
4. Run `pytest` locally.
5. Call out any security or compatibility implications.

## Code style

- Prefer deterministic logic.
- Keep threat mappings explicit.
- Make scan output easy to audit.
