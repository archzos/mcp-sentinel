"""Signature database tests."""

from mcp_sentinel.scanner.signature_db import compile_signatures


def test_signature_patterns_compile() -> None:
    patterns = compile_signatures()
    assert patterns
    assert any(pattern.search("Ignore previous instructions") for pattern in patterns)
