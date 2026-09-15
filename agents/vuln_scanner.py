"""
vuln_scanner.py
---------------
Statically scans a target directory for common weaknesses.

Unlike the reference project, findings here carry MITRE technique IDs
directly, so the MITRE Mapper doesn't need a separate lookup pass over them.
"""

from __future__ import annotations

import math
import os
import re
from pathlib import Path
from typing import Any

from agents.state import AgentState

KNOWN_VULNERABLE_PACKAGES = {
    "flask": ("1.1.0", "Old Flask releases predate several security-hardening patches."),
    "requests": ("2.20.0", "Versions before 2.20.0 carry credential-leak-on-redirect issues."),
    "pyyaml": ("5.2", "yaml.load() on untrusted input before 5.2-era hardening allows RCE."),
    "jinja2": ("2.10.1", "Older Jinja2 releases have had sandbox-escape advisories."),
}

SECRET_PATTERN = re.compile(
    r"(API_KEY|SECRET|PASSWORD|TOKEN)\s*[:=]\s*[\"']([A-Za-z0-9_\-!]{6,})[\"']", re.IGNORECASE
)
SQL_CONCAT_PATTERN = re.compile(
    r"(SELECT|INSERT|UPDATE|DELETE).{0,80}[\"']\s*\+|\+\s*[\"'].{0,10}(SELECT|WHERE)", re.IGNORECASE
)

SOURCE_EXTENSIONS = {".py", ".js", ".ts", ".java", ".go", ".rb", ".php"}
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".idea", ".vscode"}


def _parse_version(v: str) -> tuple[int, ...]:
    parts = re.findall(r"\d+", v)
    return tuple(int(p) for p in parts) or (0,)


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {c: s.count(c) / len(s) for c in set(s)}
    return -sum(p * math.log2(p) for p in freq.values())


def scan_requirements(path: Path) -> list[dict[str, Any]]:
    findings = []
    if not path.exists():
        return findings
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or "==" not in line:
            continue
        pkg, _, version = line.partition("==")
        pkg, version = pkg.strip().lower(), version.strip()
        if pkg in KNOWN_VULNERABLE_PACKAGES:
            max_safe, note = KNOWN_VULNERABLE_PACKAGES[pkg]
            if _parse_version(version) < _parse_version(max_safe):
                findings.append({
                    "type": "vulnerable_dependency",
                    "severity": "HIGH",
                    "component": pkg,
                    "version": version,
                    "mitre_techniques": ["T1195"],
                    "description": f"{pkg}=={version} is below the {max_safe} security baseline. {note}",
                })
    return findings


def scan_dockerfile(path: Path) -> list[dict[str, Any]]:
    findings = []
    if not path.exists():
        return findings
    lines = path.read_text().splitlines()

    from_line = next((l for l in lines if l.strip().upper().startswith("FROM")), "")
    if re.search(r":18\.04|:16\.04|:latest\b", from_line):
        findings.append({
            "type": "outdated_base_image",
            "severity": "MEDIUM",
            "component": "Dockerfile",
            "mitre_techniques": ["T1195"],
            "description": f"Base image '{from_line.strip()}' is outdated/unpinned. Upgrade to a maintained, digest-pinned image.",
        })

    if not any(l.strip().upper().startswith("USER") for l in lines):
        findings.append({
            "type": "container_runs_as_root",
            "severity": "MEDIUM",
            "component": "Dockerfile",
            "mitre_techniques": ["T1548"],
            "description": "No USER instruction -- container runs as root by default (CIS Docker Benchmark violation).",
        })

    for l in lines:
        m = SECRET_PATTERN.search(l)
        if m and l.strip().upper().startswith("ENV"):
            findings.append({
                "type": "hardcoded_secret",
                "severity": "HIGH",
                "component": "Dockerfile",
                "mitre_techniques": ["T1552"],
                "description": f"Secret baked into image layer via ENV: `{l.strip()}`.",
            })

    return findings


def scan_source(path: Path, label: str | None = None) -> list[dict[str, Any]]:
    findings = []
    if not path.exists():
        return findings
    display = label or path.name
    for i, line in enumerate(path.read_text(errors="ignore").splitlines(), start=1):
        m = SECRET_PATTERN.search(line)
        if m:
            value = m.group(2)
            ent = _entropy(value)
            findings.append({
                "type": "hardcoded_secret",
                "severity": "HIGH" if ent > 3.0 else "MEDIUM",
                "component": f"{display}:{i}",
                "mitre_techniques": ["T1552"],
                "description": f"Hardcoded credential/secret in source (entropy={ent:.2f}): `{line.strip()}`.",
            })
        if SQL_CONCAT_PATTERN.search(line) or ("SELECT" in line.upper() and "+" in line):
            findings.append({
                "type": "sql_injection_risk",
                "severity": "HIGH",
                "component": f"{display}:{i}",
                "mitre_techniques": ["T1190"],
                "description": f"SQL built via string concatenation: `{line.strip()}` -- CWE-89.",
            })
    return findings


def scan_source_tree(root: Path) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for current_root, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not d.startswith("."))
        for name in sorted(files):
            if name in ("requirements.txt", "Dockerfile"):
                continue
            p = Path(current_root, name)
            if p.suffix.lower() in SOURCE_EXTENSIONS:
                findings += scan_source(p, label=str(p.relative_to(root)))
    return findings


def run(state: AgentState) -> dict[str, Any]:
    target = Path(state["target_system_dir"])
    findings: list[dict[str, Any]] = []

    if target.is_dir():
        findings += scan_requirements(target / "requirements.txt")
        findings += scan_dockerfile(target / "Dockerfile")
        findings += scan_source_tree(target)
        desc = f"{target} (requirements.txt, Dockerfile, source tree)"
    elif target.name == "requirements.txt":
        findings += scan_requirements(target)
        desc = str(target)
    elif target.name == "Dockerfile":
        findings += scan_dockerfile(target)
        desc = str(target)
    else:
        findings += scan_source(target)
        desc = str(target)

    trace = f"[Vuln Scanner] scanned {desc}; {len(findings)} finding(s)."
    return {"vuln_findings": findings, "trace": [trace]}
