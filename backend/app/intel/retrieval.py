"""Lightweight evidence search and optional local embedding adapter (P2-F).

Starts with deterministic, dependency-free token ranking across stored evidence (portable to SQLite
and PostgreSQL without requiring a vector database). An optional loopback-only Ollama embedding
adapter is provided for future semantic-retrieval benchmarks; similarity never proves ownership.
"""

import math
import re
from typing import Any, Protocol

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import Evidence

_WORD = re.compile(r"[a-z0-9._-]{2,}")


class EmbeddingProvider(Protocol):
    name: str

    def embed(self, text: str) -> list[float]: ...


class OllamaEmbeddingProvider:
    """Loopback-only embedding adapter (e.g. `nomic-embed-text` or `bge-small-en-v1.5`)."""

    def __init__(self, base_url: str, name: str, timeout: float = 30.0) -> None:
        self.base_url, self.name, self.timeout = base_url, name, timeout

    def embed(self, text: str) -> list[float]:
        try:
            reply = httpx.post(
                f"{self.base_url}/api/embeddings",
                json={"model": self.name, "prompt": text[:2000]},
                timeout=self.timeout,
                trust_env=False,
            )
            reply.raise_for_status()
            vector = reply.json()["embedding"]
            if not isinstance(vector, list) or not vector:
                raise ValueError("empty embedding")
            return [float(x) for x in vector]
        except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
            raise RuntimeError(f"Local embedding request failed: {type(exc).__name__}") from exc


def embedding_provider() -> EmbeddingProvider | None:
    settings = get_settings()
    if settings.embedding_provider == "none":
        return None
    return OllamaEmbeddingProvider(settings.model_base_url, settings.embedding_model, settings.model_timeout_seconds)


def cosine(a: list[float], b: list[float]) -> float:
    if not a or len(a) != len(b):
        return 0.0
    dot = sum(x * y for x, y in zip(a, b, strict=True))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    return round(dot / (na * nb), 6) if na and nb else 0.0


def rank_evidence(db: Session, org_id: str, query: str, *, limit: int = 8) -> list[dict[str, Any]]:
    """Deterministic lexical ranking over stored evidence metadata and non-expired text."""
    terms = sorted(set(_WORD.findall(query.lower())))
    if not terms:
        return []
    rows = db.scalars(
        select(Evidence)
        .where(Evidence.organisation_id == org_id, Evidence.expired_at.is_(None))
        .order_by(Evidence.collected_at.desc())
        .limit(500)
    )
    scored: list[tuple[float, Evidence]] = []
    for row in rows:
        haystack = f"{row.source_name} {row.source_reference} {row.evidence_type} {row.content}".lower()
        hits = sum(1 for t in terms if t in haystack)
        if not hits:
            continue
        freq = sum(min(haystack.count(t), 5) for t in terms)
        # Coverage dominates raw frequency so multi-term queries surface precise records first.
        score = hits * 10.0 + math.log1p(freq)
        scored.append((score, row))
    scored.sort(key=lambda item: (-item[0], -item[1].collected_at.timestamp(), item[1].id))
    return [
        {
            "id": row.id,
            "type": row.evidence_type,
            "source_name": row.source_name,
            "source_reference": row.source_reference[:160],
            "score": round(score, 2),
        }
        for score, row in scored[:limit]
    ]
