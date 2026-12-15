from langchain_core.runnables import RunnableLambda

from agents.triage import TriageResult, build_graph


def fake_chain(_prompt):
    return TriageResult(
        verdict="malicious",
        category="brute_force",
        severity="high",
        reasoning="stub",
    )


def test_triage_graph_returns_structured_result():
    graph = build_graph(chain=RunnableLambda(fake_chain))
    alert = {
        "id": 1,
        "timestamp": "2026-12-04T10:00:00",
        "source_ip": "185.1.2.3",
        "message": "47 failed SSH logins for root from 185.1.2.3 in 2 minutes",
    }
    result = graph.invoke({"alert": alert})["triage"]
    assert result.verdict == "malicious"
    assert result.severity == "high"