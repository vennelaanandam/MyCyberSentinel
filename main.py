"""CLI entry point -- runs the full pipeline against the sample logs."""

from __future__ import annotations

from pathlib import Path

from orchestrator import build_graph


def main():
    initial_state = {
        "log_paths": ["data/logs"],
        "target_system_dir": "data/target_system",
        "cve_kb_path": "data/knowledge_base/cve_database.json",
        "mitre_kb_path": "data/knowledge_base/mitre_attack.json",
        "db_path": "data/sentinel.db",
        "mode": "demo",
    }

    graph = build_graph()
    result = graph.invoke(initial_state)

    print("=" * 70)
    print("PIPELINE TRACE")
    print("=" * 70)
    for line in result["trace"]:
        print("-", line)

    print()
    print("=" * 70)
    print("INCIDENT PLAN")
    print("=" * 70)
    plan = result["incident_plan"]
    print(f"Overall severity: {plan['overall_severity']}")
    print(f"Repeat offenders: {plan['repeat_offenders'] or 'none'}")
    print()
    print("Executive summary:")
    print(" ", plan["executive_summary"])
    print()
    print("Immediate containment actions:")
    for a in plan["immediate_containment_actions"]:
        print("  *", a)

    out = Path("incident_report.md")
    with out.open("w", encoding="utf-8") as f:
        f.write("# MyCyberSentinel - Incident Report\n\n")
        f.write(f"**Overall severity:** {plan['overall_severity']}\n\n")
        f.write("## Pipeline Trace\n")
        for line in result["trace"]:
            f.write(f"- {line}\n")
        f.write("\n## Executive Summary\n")
        f.write(plan["executive_summary"] + "\n\n")
        f.write("## Immediate Containment Actions\n")
        for a in plan["immediate_containment_actions"]:
            f.write(f"1. {a}\n")

    print()
    print(f"[saved report to {out.resolve()}]")


if __name__ == "__main__":
    main()