"""
state.py
--------
The shared graph state passed between every agent node in the LangGraph
StateGraph. Each agent reads the fields it needs and returns a partial
update (a dict) that LangGraph merges back into the overall state.
"""

from __future__ import annotations

import operator
from typing import Annotated, Any, TypedDict


class AgentState(TypedDict, total=False):
    # --- inputs (set once, before graph.invoke) ---
    # any number of log files (each checked against BOTH the auth-log and
    # network-log heuristics -- see log_monitor_agent.py), so a caller
    # doesn't need to know in advance which file is which
    log_paths: list[str]
    target_system_dir: str
    cve_kb_path: str
    compliance_kb_dir: str
    ir_playbook_path: str
    mode: str  # "demo" or "live"

    # --- Log Monitor Agent output ---
    detected_events: list[dict[str, Any]]

    # --- Vulnerability Scanner Agent output ---
    vuln_findings: list[dict[str, Any]]

    # --- Threat Intelligence Agent output ---
    threat_matches: list[dict[str, Any]]

    # --- Policy Checker Agent output ---
    policy_gaps: list[dict[str, Any]]

    # --- Incident Response Agent output ---
    incident_plan: dict[str, Any]

    # --- bookkeeping ---
    overall_severity: str
    # log_monitor and vuln_scanner run concurrently (fan-out from START) and both
    # append to `trace` in the same super-step, so this needs a reducer to merge
    # both writes instead of one silently overwriting the other.
    trace: Annotated[list[str], operator.add]
