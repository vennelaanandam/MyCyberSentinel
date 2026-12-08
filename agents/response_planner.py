"""
response_planner.py
-------------------
Final synthesis agent. Takes everything upstream (events, threat matches,
MITRE mappings, repeat offenders) and produces a prioritized incident
response plan.

Two things this adds over the reference project:
  1. Repeat-offender actions: if a source IP is a known repeat offender,
     the plan explicitly escalates containment (block permanently, not just
     for this incident).
  2. MITRE technique references: every action cites the ATT&CK technique(s)
     it addresses, so the plan ties back to a standardized threat model.
"""

from __future__ import annotations

from typing import Any

from agents.state import AgentState

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def _overall_severity(events: list[dict], repeat_offenders: list[str]) -> str:
    if not events:
        return "INFO"
    base = min(events, key=lambda e: SEVERITY_ORDER.get(e["severity"], 9))["severity"]
    # escalate one level if any repeat offender is involved
    if repeat_offenders:
        if base == "HIGH":
            base = "CRITICAL"
        elif base == "MEDIUM":
            base = "HIGH"
    return base


def _immediate_actions(events: list[dict], repeat_offenders: set[str], mitre_index: dict) -> list[str]:
    actions: list[str] = []
    seen: set[str] = set()

    for e in sorted(events, key=lambda e: SEVERITY_ORDER.get(e["severity"], 9)):
        ip = e.get("source_ip")
        key = (e["type"], ip)
        if key in seen:
            continue
        seen.add(key)

        techs = mitre_index.get(e["description"], [])
        tech_ref = f" (ATT&CK: {', '.join(techs)})" if techs else ""

        if e["type"] == "brute_force_then_success":
            action = (
                f"Immediately disable/rotate credentials for the compromised account and block "
                f"source IP {ip} at the firewall/WAF. Force re-authentication with MFA for all admin accounts."
            )
            if ip in repeat_offenders:
                action += (
                    f" NOTE: {ip} is a repeat offender -- apply a permanent block, not an incident-scoped one."
                )
            actions.append(action + tech_ref)

        elif e["type"] == "privilege_escalation":
            actions.append(
                f"Audit and revoke any accounts created or modified during the incident window "
                f"(check for accounts like 'svc_backup'). Review sudoers changes on the affected host." + tech_ref
            )

        elif e["type"] == "possible_data_exfiltration":
            actions.append(
                f"Isolate the affected host from the network to stop further outbound transfer, and preserve "
                f"packet captures / flow logs for {ip} for forensic review." + tech_ref
            )

        elif e["type"] == "port_scan":
            actions.append(
                f"Block/rate-limit source IP {ip} at the perimeter firewall and confirm no internal "
                f"service accepted an unauthorized connection during the scan window." + tech_ref
            )

    return actions


def _synthesize_summary(events: list[dict], repeat_offenders: list[str], severity: str) -> str:
    if not events:
        return "No anomalies were detected in this run. No incident response action required."

    n_crit = sum(1 for e in events if e["severity"] == "CRITICAL")
    repeat_note = (
        f" {len(repeat_offenders)} source IP(s) have been seen on more than one day and are flagged as repeat offenders."
        if repeat_offenders else ""
    )
    return (
        f"This run surfaced {len(events)} log-based anomaly/anomalies for an overall severity of {severity}. "
        f"{n_crit} event(s) are CRITICAL and indicate a likely active compromise pattern "
        f"(credential brute-force followed by successful login and privilege escalation).{repeat_note} "
        f"Immediate containment should be executed before remediation."
    )


def run(state: AgentState) -> dict[str, Any]:
    events = state.get("detected_events", [])
    mitre_mappings = state.get("mitre_mappings", [])
    repeat_offenders = state.get("repeat_offenders", [])
    repeat_set = set(repeat_offenders)

    # index MITRE techniques by the finding's description so we can look them
    # up when building actions -- the mapping output uses the description as
    # the natural key back to the event
    mitre_index: dict[str, list[str]] = {}
    for m in mitre_mappings:
        mitre_index[m["finding_description"]] = [t["id"] for t in m["techniques"]]

    severity = _overall_severity(events, repeat_offenders)
    immediate = _immediate_actions(events, repeat_set, mitre_index)

    plan = {
        "overall_severity": severity,
        "executive_summary": _synthesize_summary(events, repeat_offenders, severity),
        "immediate_containment_actions": immediate,
        "repeat_offenders": repeat_offenders,
    }

    trace = (
        f"[Response Planner] synthesized plan for {len(events)} event(s); "
        f"overall severity={severity}, {len(immediate)} immediate action(s)."
    )

    return {"incident_plan": plan, "overall_severity": severity, "trace": [trace]}

_log_only_run = run

def run(state):
    result = _log_only_run(state)
    findings = state.get("vuln_findings", [])
    actions = []
    for f in findings:
        action = f"Fix {f['type']} in {f['component']} (ATT&CK: {', '.join(f['mitre_techniques'])})"
        if action not in actions:
            actions.append(action)
    plan = result["incident_plan"]
    plan["immediate_containment_actions"] += actions
    plan["executive_summary"] += f" The code scan also found {len(findings)} weakness(es) to fix."
    if findings and plan["overall_severity"] == "INFO":
        plan["overall_severity"] = result["overall_severity"] = "HIGH"
    result["trace"].append(f"[Response Planner] added {len(actions)} code fix action(s).")
    return result
