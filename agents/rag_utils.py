"""
rag_utils.py
------------
Minimal, dependency-free Retrieval-Augmented Generation (RAG) utilities.

Rather than pulling in a heavyweight vector database, this module implements
a small TF-IDF + cosine-similarity retriever from the standard library. This
keeps the coursework prototype easy to run anywhere while still demonstrating
the core RAG mechanic used by the Threat Intelligence Agent and the Policy
Checker Agent: turn a natural-language query into a ranked set of relevant
source documents, then hand those documents to the "generation" step so the
agent's output is grounded in real reference material instead of invented
from nothing.

Swap this class out for a real vector store (FAISS, Chroma, pgvector, etc.)
with embedding-based similarity in a production system; the retrieve()
interface would stay the same.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any


_TOKEN_RE = re.compile(r"[a-z0-9]+")


def _tokenize(text: str) -> list[str]:
    return _TOKEN_RE.findall(text.lower())


@dataclass
class Document:
    doc_id: str
    text: str
    metadata: dict[str, Any] = field(default_factory=dict)


class TfidfRetriever:
    """A tiny TF-IDF retriever over an in-memory document set."""

    def __init__(self, documents: list[Document]):
        self.documents = documents
        self._doc_tokens: list[list[str]] = [_tokenize(d.text) for d in documents]
        self._doc_freq: Counter = Counter()
        for tokens in self._doc_tokens:
            for term in set(tokens):
                self._doc_freq[term] += 1
        self._n_docs = max(len(documents), 1)
        self._doc_vectors: list[dict[str, float]] = [
            self._vectorize(tokens) for tokens in self._doc_tokens
        ]

    def _idf(self, term: str) -> float:
        df = self._doc_freq.get(term, 0)
        # smoothed idf, avoids div-by-zero for unseen query terms
        return math.log((1 + self._n_docs) / (1 + df)) + 1.0

    def _vectorize(self, tokens: list[str]) -> dict[str, float]:
        tf = Counter(tokens)
        vec = {term: count * self._idf(term) for term, count in tf.items()}
        norm = math.sqrt(sum(v * v for v in vec.values())) or 1.0
        return {term: v / norm for term, v in vec.items()}

    @staticmethod
    def _cosine(a: dict[str, float], b: dict[str, float]) -> float:
        if len(b) < len(a):
            a, b = b, a
        return sum(v * b.get(term, 0.0) for term, v in a.items())

    def retrieve(self, query: str, k: int = 3) -> list[tuple[Document, float]]:
        """Return the top-k (document, score) pairs for a query string."""
        q_vec = self._vectorize(_tokenize(query))
        scored = [
            (doc, self._cosine(q_vec, doc_vec))
            for doc, doc_vec in zip(self.documents, self._doc_vectors)
        ]
        scored.sort(key=lambda pair: pair[1], reverse=True)
        return [pair for pair in scored[:k] if pair[1] > 0]
