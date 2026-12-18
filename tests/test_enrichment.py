from langchain_core.runnables import RunnableLambda

from agents.enrichment import lookup_ip
from agents.pipeline import build_pipeline
from agents.triage import TriageResult


def test_private_ip_is_skipped():
    assert lookup_ip("10.0.0.5")["status"] == "skipped"


def test_missing_key_is_skipped(monkeypatch):
    monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)
    assert lookup_ip("8.8.8.8", api_key=None)["status"] == "skipped"


def test_pipeline_passes_enrichment_to_triage():
    seen = {}

    def fake_chain(prompt):
        seen["prompt"] = prompt
        return TriageResult(
            verdict="malicious",
            category="brute_force",
            severity="high",
            reasoning="stub",
        )

    def fake_lookup(_ip):
        return {
            "status": "ok",
            "abuse_score": 97,
            "total_reports": 300,
            "country": "RU",
            "isp": "x",
        }

    graph = build_pipeline(chain=RunnableLambda(fake_chain), lookup=fake_lookup)
    alert = {
        "id": 1,
        "timestamp": "2026-12-18T10:00:00",
        "source_ip": "185.1.2.3",
        "message": "47 failed SSH logins for root from 185.1.2.3 in 2 minutes",
    }
    state = graph.invoke({"alert": alert})
    assert state["enrichment"]["abuse_score"] == 97
    assert "abuse score 97" in seen["prompt"]