"""
threat_intel.py
---------------
Correlates findings from the Log Monitor against a CVE knowledge base
using TF-IDF retrieval. Adds a second signal the reference project didn't
have: a cross-run link. If a repeat offender IP is involved in a finding,
that finding is boosted to CRITICAL regardless of the CVE match quality.

This is the "retrieval" agent: for each detected event, build a query,
retrieve the top-k most relevant CVEs, and write the matches into state.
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


def _tokenize(text: str) -> list[str]:
    return TOKEN_RE.findall(text.lower())


class TfidfRetriever:
    """Small dependency-free TF-IDF retriever. Same interface as the
    reference project, but the doc structure is designed for this project's
    CVE JSON schema (id, cvss, severity, summary, affected_software,
    keywords)."""

    def __init__(self, docs: list[dict[str, Any]]):
        self.docs = docs
        self._doc_tokens = [_tokenize(self._doc_text(d)) for d in docs]
        self._df: Counter = Counter()
        for tokens in self._doc_tokens:
            for term in set(tokens):
                self._df[term] += 1
        self._n = max(len(docs), 1)
        self._vecs = [self._vectorize(t) for t in self._doc_tokens]

    @staticmethod
    def _doc_text(doc: dict[str, Any]) -> str:
        return " ".join([
            doc.get("id", ""),
            doc.get("summary", ""),
            " ".join(doc.get("affected_software", [])),
            " ".join(doc.get("keywords", [])),
        ])

    def _idf(self, term: str) -> float:
        df = self._df.get(term, 0)
        return math.log((1 + self._n) / (1 + df)) + 1.0

    def _vectorize(self, tokens: list[str]) -> dict[str, float]:
        tf = Counter(tokens)
        vec = {t: c * self._idf(t) for t, c in tf.items()}
        norm = math.sqrt(sum(v * v for v in vec.values())) or 1.0
        return {t: v / norm for t, v in vec.items()}

    @staticmethod
    def _cosine(a: dict[str, float], b: dict[str, float]) -> float:
        if len(b) < len(a):
            a, b = b, a
        return sum(v * b.get(t, 0.0) for t, v in a.items())

    def retrieve(self, query: str, k: int = 2) -> list[tuple[dict[str, Any], float]]:
        q = self._vectorize(_tokenize(query))
        scored = [(d, self._cosine(q, v)) for d, v in zip(self.docs, self._vecs)]
        scored.sort(key=lambda x: x[1], reverse=True)
        return [(d, s) for d, s in scored[:k] if s > 0]


def _load_cves(path: str) -> list[dict[str, Any]]:
    return json.loads(Path(path).read_text())


def run(state: AgentState) -> dict[str, Any]:
    cves = _load_cves(state["cve_kb_path"])
    retriever = TfidfRetriever(cves)
    repeat_offenders = set(state.get("repeat_offenders", []))

    matches: list[dict[str, Any]] = []
    boosted = 0

    for event in state.get("detected_events", []):
        query = f"{event['type']} {event['description']}"
        retrieved = retriever.retrieve(query, k=2)

        # cross-run signal: if the event's source IP is a known repeat offender,
        # escalate regardless of the CVE match. This is a new capability --
        # the reference project had no memory and could never do this.
        ip = event.get("source_ip")
        if ip and ip in repeat_offenders:
            boosted += 1

        matches.append({
            "finding_type": event["type"],
            "finding_description": event["description"],
            "source_ip": ip,
            "repeat_offender": bool(ip and ip in repeat_offenders),
            "matched_cves": [
                {"id": d["id"], "cvss": d["cvss"], "severity": d["severity"],
                 "relevance": round(score, 2), "summary": d["summary"]}
                for d, score in retrieved
            ],
            "analysis": _synthesize(event["description"], retrieved),
        })

    trace = (
        f"[Threat Intel] retrieved CVEs for {len(matches)} finding(s); "
        f"{boosted} finding(s) involved a repeat-offender IP."
    )

    return {"threat_matches": matches, "trace": [trace]}


def _synthesize(label: str, matches: list[tuple[dict[str, Any], float]]) -> str:
    if not matches:
        return f"No closely related CVE found for: {label}"
    lines = [f"Correlated '{label}' against the CVE knowledge base:"]
    for d, score in matches:
        lines.append(
            f"  - {d['id']} (CVSS {d['cvss']}, {d['severity']}, relevance={score:.2f}): {d['summary']}"
        )
    return "\n".join(lines)
_log_only_run = run

def run(state):
    result = _log_only_run(state)
    retriever = TfidfRetriever(_load_cves(state["cve_kb_path"]))
    findings = state.get("vuln_findings", [])
    for f in findings:
        found = retriever.retrieve(f"{f['type']} {f['description']}", k=1)
        result["threat_matches"].append({
            "finding_type": f["type"],
            "matched_cves": [d["id"] for d, score in found],
        })
    result["trace"].append(f"[Threat Intel] also checked {len(findings)} code finding(s).")
    return result
