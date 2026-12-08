"""
log_monitor.py
--------------
Reads SSH/auth and firewall logs, flags anomalies using regex + thresholds,
and records every detected event to SQLite for cross-run analysis.

Two new things compared to a simple log scanner:
  1. Persistence: every event is written to a SQLite DB, so repeat offenders
     can be detected across multiple runs.
  2. Repeat-offender detection: after inserting, we query how many times each
     source IP has been seen historically, and surface any that cross a
     threshold.

Detection rules (regex + counting, not LLM -- precision matters here):
  * brute_force_then_success : N failed logins from one IP, then a success
  * privilege_escalation     : sudo/useradd/usermod by a flagged user
  * port_scan                : many DENY events to distinct ports from one IP
  * possible_data_exfiltration : large outbound transfer to external host
"""

from __future__ import annotations

import os
import re
import sqlite3
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any

from agents.state import AgentState

# --- tunables ---
FAILED_THRESHOLD = 3
PORT_SCAN_THRESHOLD = 5
EXFIL_BYTES_THRESHOLD = 50_000_000
REPEAT_OFFENDER_THRESHOLD = 2  # seen in >= N runs -> flagged as repeat offender
INTERNAL_PREFIXES = ("10.", "192.168.", "172.16.", "8.8.8.8")

# --- regex patterns ---
FAILED_RE = re.compile(
    r"^(?P<ts>\S+) sshd\[\d+\]: Failed password for (?P<user>\S+) from (?P<ip>\S+) port"
)
ACCEPTED_PW_RE = re.compile(
    r"^(?P<ts>\S+) sshd\[\d+\]: Accepted password for (?P<user>\S+) from (?P<ip>\S+) port"
)
ACCEPTED_KEY_RE = re.compile(
    r"^(?P<ts>\S+) sshd\[\d+\]: Accepted publickey for (?P<user>\S+) from (?P<ip>\S+) port"
)
SUDO_RE = re.compile(
    r"^(?P<ts>\S+) sudo\[\d+\]: (?P<user>\S+) : .*COMMAND=(?P<cmd>.+)$"
)
FIREWALL_DENY_RE = re.compile(
    r"^(?P<ts>\S+) firewall: DENY TCP (?P<src>[\d.]+):\d+ -> (?P<dst>[\d.]+):(?P<port>\d+)"
)
FIREWALL_ALLOW_RE = re.compile(
    r"^(?P<ts>\S+) firewall: ALLOW TCP (?P<src>[\d.]+):\d+ -> (?P<dst>[\d.]+):\d+(?: bytes=(?P<bytes>\d+))?"
)

LOG_EXTENSIONS = {".log", ".txt"}
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".idea", ".vscode"}


# ---------- SQLite persistence ----------

def _init_db(db_path: str) -> None:
    """Create the events table if it doesn't exist. Called on every run --
    idempotent, safe to repeat."""
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS events (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            run_ts      TEXT NOT NULL,
            event_ts    TEXT,
            event_type  TEXT NOT NULL,
            severity    TEXT NOT NULL,
            source_ip   TEXT,
            description TEXT
        )
    """)
    conn.execute("CREATE INDEX IF NOT EXISTS idx_source_ip ON events(source_ip)")
    conn.commit()
    conn.close()


def _persist_events(db_path: str, events: list[dict[str, Any]]) -> None:
    """Insert this run's events into the DB, tagged with the run timestamp."""
    if not events:
        return
    run_ts = datetime.utcnow().isoformat(timespec="seconds")
    conn = sqlite3.connect(db_path)
    conn.executemany(
        "INSERT INTO events (run_ts, event_ts, event_type, severity, source_ip, description) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        [
            (
                run_ts,
                e.get("ts"),
                e.get("type", "unknown"),
                e.get("severity", "LOW"),
                e.get("source_ip"),
                e.get("description", ""),
            )
            for e in events
        ],
    )
    conn.commit()
    conn.close()


def _find_repeat_offenders(db_path: str) -> list[str]:
    """Return source IPs that have appeared in >= REPEAT_OFFENDER_THRESHOLD
    distinct runs, using COUNT(DISTINCT substr(event_ts, 1, 10)) so multiple events from the
    same IP in a single run don't inflate the count."""
    conn = sqlite3.connect(db_path)
    rows = conn.execute(
        """
        SELECT source_ip, COUNT(DISTINCT substr(event_ts, 1, 10)) AS runs_seen
        FROM events
        WHERE source_ip IS NOT NULL
        GROUP BY source_ip
        HAVING runs_seen >= ?
        ORDER BY runs_seen DESC
        """,
        (REPEAT_OFFENDER_THRESHOLD,),
    ).fetchall()
    conn.close()
    return [ip for ip, _ in rows]


# ---------- log reading ----------

def _read_lines(path: str) -> list[str]:
    """Read a single file, or walk a folder and read every .log/.txt file
    inside it (skipping junk folders). Both analyzers run over the same
    combined lines and ignore formats they don't recognize."""
    p = Path(path)
    if p.is_file():
        return p.read_text(errors="ignore").splitlines()
    if not p.is_dir():
        raise FileNotFoundError(f"Log path not found: {path}")

    lines: list[str] = []
    for root, dirs, files in os.walk(p):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not d.startswith("."))
        for name in sorted(files):
            if Path(name).suffix.lower() in LOG_EXTENSIONS:
                lines.extend(Path(root, name).read_text(errors="ignore").splitlines())
    return lines


# ---------- analysis ----------

def _analyze_auth_log(lines: list[str]) -> tuple[list[dict[str, Any]], set[str]]:
    events: list[dict[str, Any]] = []
    failed_by_ip: dict[str, list[dict[str, str]]] = defaultdict(list)
    flagged_ips: set[str] = set()
    flagged_users: set[str] = set()

    for line in lines:
        m = FAILED_RE.match(line)
        if m:
            failed_by_ip[m["ip"]].append({"ts": m["ts"], "user": m["user"]})
            continue

        m = ACCEPTED_PW_RE.match(line)
        if m:
            ip, ts, user = m["ip"], m["ts"], m["user"]
            prior = failed_by_ip.get(ip, [])
            if len(prior) >= FAILED_THRESHOLD:
                flagged_ips.add(ip)
                flagged_users.add(user)
                events.append({
                    "type": "brute_force_then_success",
                    "severity": "CRITICAL",
                    "source_ip": ip,
                    "ts": ts,
                    "description": (
                        f"{len(prior)} failed SSH logins from {ip} "
                        f"(targeting {', '.join(sorted({f['user'] for f in prior}))}) "
                        f"immediately followed by a SUCCESSFUL password login as '{user}' at {ts}."
                    ),
                })
            continue

        m = ACCEPTED_KEY_RE.match(line)
        if m:
            continue  # key-based logins are normal

        m = SUDO_RE.match(line)
        if m and m["user"] in flagged_users:
            events.append({
                "type": "privilege_escalation",
                "severity": "CRITICAL",
                "source_ip": next(iter(flagged_ips), "unknown"),
                "ts": m["ts"],
                "description": (
                    f"Privilege-escalation command run by '{m['user']}' shortly after a "
                    f"brute-force-derived login: {m['cmd']} at {m['ts']}."
                ),
            })

    for ip, failures in failed_by_ip.items():
        if len(failures) >= FAILED_THRESHOLD and ip not in flagged_ips:
            events.append({
                "type": "brute_force_attempt",
                "severity": "HIGH",
                "source_ip": ip,
                "ts": failures[-1]["ts"],
                "description": f"{len(failures)} failed SSH login attempts from {ip}, no successful login observed.",
            })

    return events, flagged_ips


def _analyze_network_log(lines: list[str]) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    denies_by_ip: dict[str, list[dict[str, str]]] = defaultdict(list)

    for line in lines:
        m = FIREWALL_DENY_RE.match(line)
        if m:
            denies_by_ip[m["src"]].append({"ts": m["ts"], "port": m["port"], "dst": m["dst"]})
            continue

        m = FIREWALL_ALLOW_RE.match(line)
        if m and m["bytes"]:
            nbytes = int(m["bytes"])
            dst = m["dst"]
            if nbytes >= EXFIL_BYTES_THRESHOLD and not dst.startswith(INTERNAL_PREFIXES):
                events.append({
                    "type": "possible_data_exfiltration",
                    "severity": "CRITICAL",
                    "source_ip": m["src"],
                    "ts": m["ts"],
                    "description": (
                        f"Outbound transfer of {nbytes:,} bytes from {m['src']} to external host "
                        f"{dst} at {m['ts']} -- unusually large and destination is not internal."
                    ),
                })

    for ip, denies in denies_by_ip.items():
        ports = {d["port"] for d in denies}
        if len(ports) >= PORT_SCAN_THRESHOLD:
            events.append({
                "type": "port_scan",
                "severity": "HIGH",
                "source_ip": ip,
                "ts": denies[0]["ts"],
                "description": (
                    f"{ip} probed {len(ports)} distinct destination ports "
                    f"({', '.join(sorted(ports, key=int))}) in rapid succession."
                ),
            })

    return events


# ---------- graph node ----------

def run(state: AgentState) -> dict[str, Any]:
    all_lines: list[str] = []
    for path in state["log_paths"]:
        all_lines.extend(_read_lines(path))

    auth_events, _ = _analyze_auth_log(all_lines)
    net_events = _analyze_network_log(all_lines)
    all_events = auth_events + net_events

    # --- persistence + repeat-offender detection ---
    db_path = state["db_path"]
    _init_db(db_path)
    _persist_events(db_path, all_events)
    repeat_offenders = _find_repeat_offenders(db_path)

    trace = (
        f"[Log Monitor] {len(state['log_paths'])} source(s), {len(all_lines)} lines, "
        f"{len(all_events)} event(s). Repeat offenders: "
        f"{', '.join(repeat_offenders) if repeat_offenders else 'none'}."
    )

    return {
        "detected_events": all_events,
        "repeat_offenders": repeat_offenders,
        "trace": [trace],
    }
