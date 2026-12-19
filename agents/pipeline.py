from langgraph.graph import END, START, StateGraph

from agents.enrichment import lookup_ip, make_enrichment_node
from agents.mapping import make_mapping_node
from agents.triage import AlertState, build_llm, make_triage_node


def build_pipeline(chain=None, lookup=lookup_ip, mapping=None):
    if chain is None:
        chain = build_llm()
    graph = StateGraph(AlertState)
    graph.add_node("enrichment", make_enrichment_node(lookup))
    graph.add_node("triage", make_triage_node(chain))
    graph.add_node("mapping", make_mapping_node(mapping))
    graph.add_edge(START, "enrichment")
    graph.add_edge("enrichment", "triage")
    graph.add_edge("triage", "mapping")
    graph.add_edge("mapping", END)
    return graph.compile()