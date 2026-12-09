"""
orchestrator.py
-----------------
Wires the five agents into a LangGraph StateGraph.

Graph shape:

              START
             /      \\
    log_monitor      vuln_scanner      <- run concurrently (independent data sources)
             \\      /
           threat_intel                <- joins once BOTH branches complete
                |
          policy_checker
                |
         incident_response
                |
               END

LangGraph automatically waits for all incoming edges into a node before
running it, so threat_intel only executes once both log_monitor and
vuln_scanner have written their outputs into the shared AgentState. This
fan-out/fan-in shape mirrors a real SOC workflow: log monitoring and
vulnerability scanning happen independently and continuously, but threat
correlation, compliance checking, and incident response only make sense once
both streams of evidence are available.
"""

from __future__ import annotations

from langgraph.graph import END, START, StateGraph

from agents import (
    incident_response_agent,
    log_monitor_agent,
    policy_checker_agent,
    threat_intel_agent,
    vuln_scanner_agent,
)
from agents.state import AgentState


def build_graph():
    graph = StateGraph(AgentState)

    graph.add_node("log_monitor", log_monitor_agent.run)
    graph.add_node("vuln_scanner", vuln_scanner_agent.run)
    graph.add_node("threat_intel", threat_intel_agent.run)
    graph.add_node("policy_checker", policy_checker_agent.run)
    graph.add_node("incident_response", incident_response_agent.run)

    # fan-out: both run off of START, independently
    graph.add_edge(START, "log_monitor")
    graph.add_edge(START, "vuln_scanner")

    # fan-in: threat_intel waits for both upstream branches
    graph.add_edge("log_monitor", "threat_intel")
    graph.add_edge("vuln_scanner", "threat_intel")

    graph.add_edge("threat_intel", "policy_checker")
    graph.add_edge("policy_checker", "incident_response")
    graph.add_edge("incident_response", END)

    return graph.compile()
