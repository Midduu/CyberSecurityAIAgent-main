"""
log_monitor_agent.py
---------------------
Reads system (auth) and network logs and flags anomalous activity.

Heuristics implemented (deliberately simple/explainable for a coursework
demo -- a production version would replace these with statistical baselining
and/or an LLM-based log classifier):

  * Brute-force login: >= FAILED_THRESHOLD failed SSH auth attempts from the
    same source IP.
  * Compromised credential: a successful login from an IP that was also
    seen failing repeatedly just before it (classic brute-force-then-success
    pattern, MITRE ATT&CK T1110).
  * Privilege escalation: a sudo/useradd/usermod command run by a session
    that originated from a flagged brute-force IP.
  * Port scan: many DENY firewall events to distinct destination ports from
    one source IP in a short window.
  * Possible data exfiltration: an outbound ALLOW transfer with an unusually
    large byte count to a non-internal, non-well-known destination.

Each detected anomaly becomes an entry in `detected_events`, which downstream
agents (Threat Intelligence, Incident Response) consume.
"""

from __future__ import annotations

import os
import re
from collections import defaultdict
from pathlib import Path
from typing import Any

from agents.state import AgentState

FAILED_THRESHOLD = 3
PORT_SCAN_THRESHOLD = 5
EXFIL_BYTES_THRESHOLD = 50_000_000
INTERNAL_PREFIXES = ("10.", "192.168.", "172.16.", "8.8.8.8")

FAILED_RE = re.compile(r"^(?P<ts>\S+) sshd\[\d+\]: Failed password for (?P<user>\S+) from (?P<ip>\S+) port")
ACCEPTED_PW_RE = re.compile(r"^(?P<ts>\S+) sshd\[\d+\]: Accepted password for (?P<user>\S+) from (?P<ip>\S+) port")
ACCEPTED_KEY_RE = re.compile(r"^(?P<ts>\S+) sshd\[\d+\]: Accepted publickey for (?P<user>\S+) from (?P<ip>\S+) port")
SUDO_RE = re.compile(r"^(?P<ts>\S+) sudo\[\d+\]: (?P<user>\S+) : .*COMMAND=(?P<cmd>.+)$")

FIREWALL_DENY_RE = re.compile(
    r"^(?P<ts>\S+) firewall: DENY TCP (?P<src>[\d.]+):\d+ -> (?P<dst>[\d.]+):(?P<port>\d+)"
)
FIREWALL_ALLOW_RE = re.compile(
    r"^(?P<ts>\S+) firewall: ALLOW TCP (?P<src>[\d.]+):\d+ -> (?P<dst>[\d.]+):\d+(?: bytes=(?P<bytes>\d+))?"
)


LOG_EXTENSIONS = {".log", ".txt"}
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".idea", ".vscode"}


def _read_lines(path: str) -> list[str]:
    """Read log lines from a single file, or -- for dynamically-provided
    input -- walk a folder and concatenate every .log/.txt file found in it
    (skipping junk folders). Either way, both analyze_auth_log() and
    analyze_network_log() are safe to run over the same combined lines: each
    only acts on lines matching its own regex format and silently ignores
    everything else, so a folder mixing auth-style and firewall-style log
    files (or a single file containing both) still gets fully analyzed."""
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


def analyze_auth_log(lines: list[str]) -> tuple[list[dict[str, Any]], set[str]]:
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
            prior_failures = failed_by_ip.get(ip, [])
            if len(prior_failures) >= FAILED_THRESHOLD:
                flagged_ips.add(ip)
                flagged_users.add(user)
                events.append({
                    "type": "brute_force_then_success",
                    "severity": "CRITICAL",
                    "source_ip": ip,
                    "description": (
                        f"{len(prior_failures)} failed SSH logins from {ip} "
                        f"(targeting {', '.join(sorted({f['user'] for f in prior_failures}))}) "
                        f"immediately followed by a SUCCESSFUL password login as '{user}' at {ts}."
                    ),
                    "evidence": [f"{f['ts']} failed login attempt for {f['user']}" for f in prior_failures]
                    + [f"{ts} accepted password login for {user}"],
                })
            continue

        m = ACCEPTED_KEY_RE.match(line)
        if m:
            continue  # normal key-based logins from known internal hosts, not anomalous by themselves

        m = SUDO_RE.match(line)
        if m and m["user"] in flagged_users:
            events.append({
                "type": "privilege_escalation",
                "severity": "CRITICAL",
                "source_ip": next(iter(flagged_ips), "unknown"),
                "description": (
                    f"Privilege-escalation command run by '{m['user']}' shortly after a "
                    f"brute-force-derived login: {m['cmd']} at {m['ts']}."
                ),
                "evidence": [line],
            })

    for ip, failures in failed_by_ip.items():
        if len(failures) >= FAILED_THRESHOLD and ip not in flagged_ips:
            events.append({
                "type": "brute_force_attempt",
                "severity": "HIGH",
                "source_ip": ip,
                "description": f"{len(failures)} failed SSH login attempts from {ip}, no successful login observed.",
                "evidence": [f"{f['ts']} failed login attempt for {f['user']}" for f in failures],
            })

    return events, flagged_ips


def analyze_network_log(lines: list[str]) -> list[dict[str, Any]]:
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
                    "description": (
                        f"Outbound transfer of {nbytes:,} bytes from {m['src']} to external host {dst} at {m['ts']} "
                        "-- unusually large for this host and destination is not an internal or well-known endpoint."
                    ),
                    "evidence": [line],
                })

    for ip, denies in denies_by_ip.items():
        distinct_ports = {d["port"] for d in denies}
        if len(distinct_ports) >= PORT_SCAN_THRESHOLD:
            events.append({
                "type": "port_scan",
                "severity": "HIGH",
                "source_ip": ip,
                "description": (
                    f"{ip} probed {len(distinct_ports)} distinct destination ports "
                    f"({', '.join(sorted(distinct_ports, key=int))}) in rapid succession -- classic port scan signature."
                ),
                "evidence": [f"{d['ts']} DENY -> port {d['port']}" for d in denies],
            })

    return events


def run(state: AgentState) -> dict[str, Any]:
    all_lines: list[str] = []
    for path in state["log_paths"]:
        all_lines.extend(_read_lines(path))

    # both analyzers run over the SAME combined lines: each only acts on the
    # lines matching its own format and ignores everything else, so it
    # doesn't matter whether "log_paths" is one file, several files of mixed
    # styles, or a folder -- every line gets checked against both rule sets
    auth_events, _flagged = analyze_auth_log(all_lines)
    net_events = analyze_network_log(all_lines)

    all_events = auth_events + net_events
    trace_line = (f"[Log Monitor Agent] scanned {len(state['log_paths'])} log file(s) "
                  f"({len(all_lines)} total lines), found {len(all_events)} anomalous event(s).")

    return {"detected_events": all_events, "trace": [trace_line]}


_LINE_TS_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})")


def _extract_event_timestamp(event: dict[str, Any]) -> str:
    for item in event.get("evidence", []):
        m = _LINE_TS_RE.match(str(item))
        if m:
            return m.group(1)
    m = re.search(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}", event.get("description", ""))
    return m.group(0) if m else "N/A"


def analyze_logs_standalone(log_paths: list[str], include_ml: bool = True) -> dict[str, Any]:
    """Standalone execution helper for the Log Monitoring workspace.
    Preserves rule-based detection (analyze_auth_log + analyze_network_log) and
    optionally runs ML-based anomaly detection (ml_log_detector.run_ml_analysis)."""
    all_lines: list[str] = []
    for path in log_paths:
        all_lines.extend(_read_lines(path))

    auth_events, flagged_ips = analyze_auth_log(all_lines)
    net_events = analyze_network_log(all_lines)
    all_events = auth_events + net_events

    enriched_events = []
    for ev in all_events:
        enriched_events.append({
            **ev,
            "timestamp": _extract_event_timestamp(ev),
        })

    suspicious_ips = sorted({
        ev.get("source_ip", "")
        for ev in enriched_events
        if ev.get("source_ip") and ev.get("source_ip") != "unknown"
    } | set(flagged_ips))

    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for ev in enriched_events:
        sev = ev.get("severity", "INFO")
        severity_counts[sev] = severity_counts.get(sev, 0) + 1

    ml_result = None
    if include_ml:
        from agents.ml_log_detector import run_ml_analysis
        ml_result = run_ml_analysis(all_lines)

    return {
        "files_scanned": len(log_paths),
        "total_lines": len(all_lines),
        "detected_events": enriched_events,
        "suspicious_ips": suspicious_ips,
        "severity_counts": severity_counts,
        "ml_analysis": ml_result,
        "monitoring_scope": (
            "Point-in-time batch log analysis over uploaded/selected .log/.txt files "
            "(not continuous real-time daemon streaming)."
        ),
    }
