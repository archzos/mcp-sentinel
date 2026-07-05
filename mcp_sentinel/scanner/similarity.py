"""Lightweight description similarity helper."""

from __future__ import annotations

from collections import Counter
from math import sqrt


def _tokenize(text: str) -> list[str]:
    return [token.strip(".,:;!?()[]{}\"'").lower() for token in text.split() if token.strip()]


def semantic_similarity(left: str, right: str) -> float:
    left_tokens = Counter(_tokenize(left))
    right_tokens = Counter(_tokenize(right))

    def _token_cosine() -> float:
        if not left_tokens or not right_tokens:
            return 0.0
        all_keys = set(left_tokens) | set(right_tokens)
        dot = sum(left_tokens[k] * right_tokens[k] for k in all_keys)
        left_norm = sqrt(sum(v * v for v in left_tokens.values()))
        right_norm = sqrt(sum(v * v for v in right_tokens.values()))
        return dot / (left_norm * right_norm) if left_norm and right_norm else 0.0

    try:
        from sentence_transformers import SentenceTransformer  # type: ignore
    except Exception:
        return _token_cosine()

    try:
        model = SentenceTransformer("all-MiniLM-L6-v2")
        embeddings = model.encode([left, right], normalize_embeddings=True)
        left_vec, right_vec = embeddings[0], embeddings[1]
        return float(sum(a * b for a, b in zip(left_vec, right_vec)))
    except Exception:
        return _token_cosine()
