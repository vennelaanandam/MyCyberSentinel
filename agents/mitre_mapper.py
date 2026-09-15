"""
mitre_mapper.py
---------------
Maps every detected event to MITRE ATT&CK technique IDs.

Hybrid matching:
  1. TF-IDF over technique names + descriptions + keywords (fuzzy)
  2. Exact keyword substring match with hyphen normalization (deterministic)

Both matchers run; their results are unioned. A score threshold filters out
weak TF-IDF matches, and exact-keyword hits bypass the threshold.
"""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from pathlib import Path
from typing import Any

from agents.state import AgentState

TOKEN_RE = re.compile(r"[a-z0-9]+")
SCORE_THRESHOLD = 0.15


def _normalize(text: str) -> str:
    return re.sub(r"[-_/]+", " ", text.lower())


def _tokenize(text: str) -> list[str]:
    return TOKEN_RE.findall(_normalize(text))


class _Tfidf:
    def __init__(self, docs: dict[str, dict[str, Any]]):
        self.ids = list(docs.keys())
        self.docs = docs
        self._tokens = [_tokenize(self._text(docs[i])) for i in self.ids]
        self._df: Counter = Counter()
        for toks in self._tokens:
            for t in set(toks):
                self._df[t] += 1
        self._n = max(len(self.ids), 1)
        self._vecs = [self._vectorize(t) for t in self._tokens]

    @staticmethod
    def _text(t: dict[str, Any]) -> str:
        return " ".join([t.get("name", ""), t.get("description", ""), " ".join(t.get("keywords", []))])

    def _idf(self, term: str) -> float:
        return math.log((1 + self._n) / (1 + self._df.get(term, 0))) + 1.0

    def _vectorize(self, toks: list[str]) -> dict[str, float]:
        tf = Counter(toks)
        vec = {t: c * self._idf(t) for t, c in tf.items()}
        norm = math.sqrt(sum(v * v for v in vec.values())) or 1.0
        return {t: v / norm for t, v in vec.items()}

    @staticmethod
    def _cos(a: dict[str, float], b: dict[str, float]) -> float:
        if len(b) < len(a):
            a, b = b, a
        return sum(v * b.get(t, 0.0) for t, v in a.items())

    def top_k(self, query: str, k: int = 3) -> list[tuple[str, float]]:
        q = self._vectorize(_tokenize(query))
        scored = [(i, self._cos(q, v)) for i, v in zip(self.ids, self._vecs)]
        scored.sort(key=lambda x: x[1], reverse=True)
        return [(i, s) for i, s in scored[:k] if s > 0]

    def exact_keyword_hits(self, text: str) -> set[str]:
        normalized = _normalize(text)
        hits: set[str] = set()
        for tid, doc in self.docs.items():
            for kw in doc.get("keywords", []):
                if _normalize(kw) in normalized:
                    hits.add(tid)
                    break
        return hits


def run(state: AgentState) -> dict[str, Any]:
    kb = json.loads(Path(state["mitre_kb_path"]).read_text())
    mapper = _Tfidf(kb)

    mappings: list[dict[str, Any]] = []

    def _map(source: str, finding_type: str, description: str) -> dict[str, Any]:
        query = f"{finding_type} {description}"
        top = mapper.top_k(query, k=3)
        top_ids = {tid for tid, _ in top}
        exact = mapper.exact_keyword_hits(query)

        combined: dict[str, float] = {tid: score for tid, score in top}
        for tid in exact:
            if tid not in combined:
                combined[tid] = 0.5

        techniques = []
        for tid, score in sorted(combined.items(), key=lambda x: -x[1]):
            if score < SCORE_THRESHOLD and tid not in exact:
                continue
            techniques.append({
                "id": tid,
                "name": kb[tid]["name"],
                "score": round(score, 2),
                "matched_by": "keyword" if tid in exact and tid not in top_ids else "tfidf",
            })

        return {
            "source": source,
            "finding_type": finding_type,
            "finding_description": description,
            "techniques": techniques,
        }

    for event in state.get("detected_events", []):
        mappings.append(_map("log_monitor", event["type"], event["description"]))

    for finding in state.get("vuln_findings", []):
        mappings.append(_map("vuln_scanner", finding["type"], finding["description"]))

    trace = (
        f"[MITRE Mapper] mapped {len(mappings)} finding(s) to ATT&CK techniques "
        f"across {len(kb)} technique(s) in the knowledge base."
    )

    return {"mitre_mappings": mappings, "trace": [trace]}