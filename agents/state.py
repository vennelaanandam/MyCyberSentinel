"""
state.py
--------
Shared state passed between every agent in the graph.
"""

from __future__ import annotations

import operator
from typing import Annotated, Any, TypedDict


class AgentState(TypedDict, total=False):
    # --- inputs ---
    log_paths: list[str]
    target_system_dir: str
    cve_kb_path: str
    mitre_kb_path: str
    db_path: str
    mode: str

    # --- Log Monitor Agent output ---
    detected_events: list[dict[str, Any]]

    # --- Vulnerability Scanner Agent output ---
    vuln_findings: list[dict[str, Any]]

    # --- Threat Intel Agent output ---
    threat_matches: list[dict[str, Any]]

    # --- MITRE Mapper Agent output ---
    mitre_mappings: list[dict[str, Any]]

    # --- Response Planner Agent output ---
    incident_plan: dict[str, Any]

    # --- bookkeeping ---
    overall_severity: str
    repeat_offenders: list[str]
    trace: Annotated[list[str], operator.add]