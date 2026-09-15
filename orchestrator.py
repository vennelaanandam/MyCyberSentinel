"""
orchestrator.py
---------------
Wires the five agents into a LangGraph StateGraph with a real
fan-out/fan-in shape.

Graph:

                START
               /      \\
    log_monitor      vuln_scanner     <- run concurrently
               \\      /
             threat_intel             <- joins once both branches complete
                  |
            mitre_mapper              <- maps log events AND vuln findings
                  |
          response_planner
                  |
                 END

Why fan-out here but not in the reference project:
  Log Monitor and Vuln Scanner read completely independent data sources
  (log files vs. source tree). Neither needs the other's output. This is
  the textbook case for parallel execution.

  Threat Intel and MITRE Mapper both consume the joined state, so they
  run sequentially after the fan-in.
"""

from __future__ import annotations

from langgraph.graph import END, START, StateGraph

from agents import log_monitor, mitre_mapper, response_planner, threat_intel, vuln_scanner
from agents.state import AgentState


def build_graph():
    graph = StateGraph(AgentState)

    graph.add_node("log_monitor", log_monitor.run)
    graph.add_node("vuln_scanner", vuln_scanner.run)
    graph.add_node("threat_intel", threat_intel.run)
    graph.add_node("mitre_mapper", mitre_mapper.run)
    graph.add_node("response_planner", response_planner.run)

    # fan-out: both read independent data, so run concurrently
    graph.add_edge(START, "log_monitor")
    graph.add_edge(START, "vuln_scanner")

    # fan-in: threat_intel waits for both branches to complete
    graph.add_edge("log_monitor", "threat_intel")
    graph.add_edge("vuln_scanner", "threat_intel")

    # sequential from here -- each consumes the joined state
    graph.add_edge("threat_intel", "mitre_mapper")
    graph.add_edge("mitre_mapper", "response_planner")
    graph.add_edge("response_planner", END)

    return graph.compile()