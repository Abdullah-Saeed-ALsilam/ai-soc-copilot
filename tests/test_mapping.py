from langchain_core.runnables import RunnableLambda

from agents.mapping import map_to_attack
from agents.pipeline import build_pipeline
from agents.triage import TriageResult


def test_brute_force_maps_to_t1110():
    attack = map_to_attack("brute_force", "malicious")
    assert attack["id"] == "T1110"
    assert attack["tactic"] == "Credential Access"


def test_benign_has_no_technique():
    assert map_to_attack("vulnerability_scan", "benign") is None


def test_unknown_category_has_no_technique():
    assert map_to_attack("other", "malicious") is None


def test_pipeline_adds_attack_mapping():
    def fake_chain(_prompt):
        return TriageResult(
            verdict="malicious",
            category="port_scan",
            severity="medium",
            reasoning="stub",
        )

    def fake_lookup(_ip):
        return {"status": "skipped", "reason": "test"}

    graph = build_pipeline(chain=RunnableLambda(fake_chain), lookup=fake_lookup)
    alert = {
        "id": 1,
        "timestamp": "2026-12-18T10:00:00",
        "source_ip": "185.1.2.3",
        "message": "Host 185.1.2.3 probed 120 ports on 10.0.0.5 in 30 seconds",
    }
    state = graph.invoke({"alert": alert})
    assert state["attack"]["id"] == "T1046"