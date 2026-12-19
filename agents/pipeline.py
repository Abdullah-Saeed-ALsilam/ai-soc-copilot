from langgraph.graph import END, START, StateGraph

from agents.enrichment import lookup_ip, make_enrichment_node
from agents.mapping import make_mapping_node
from agents.report import build_report_llm, make_report_node
from agents.triage import AlertState, build_llm, make_triage_node


def build_pipeline(chain=None, lookup=lookup_ip, mapping=None, report_chain=None):
    if chain is None:
        chain = build_llm()
        if report_chain is None:
            report_chain = build_report_llm()
    graph = StateGraph(AlertState)
    graph.add_node("enrichment", make_enrichment_node(lookup))
    graph.add_node("triage", make_triage_node(chain))
    graph.add_node("mapping", make_mapping_node(mapping))
    graph.add_node("report", make_report_node(report_chain))
    graph.add_edge(START, "enrichment")
    graph.add_edge("enrichment", "triage")
    graph.add_edge("triage", "mapping")
    graph.add_edge("mapping", "report")
    graph.add_edge("report", END)
    return graph.compile()