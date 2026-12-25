from langchain_core.runnables import RunnableLambda

from agents.pipeline import build_pipeline
from agents.report import ReportContent, make_report_node
from agents.triage import TriageResult

ALERT = {
    "id": 1,
    "timestamp": "2026-12-19T10:00:00",
    "source_ip": "185.1.2.3",
    "message": "147 failed SSH logins for root from 185.1.2.3 in 2 minutes",
}


def triage(verdict="malicious", category="brute_force"):
    return TriageResult(
        verdict=verdict, category=category, severity="high", reasoning="stub"
    )


def test_benign_alert_has_no_report():
    node = make_report_node()
    state = {"alert": ALERT, "triage": triage("benign", "vulnerability_scan")}
    assert node(state)["report"] is None


def test_malicious_report_has_all_sections():
    node = make_report_node()
    state = {
        "alert": ALERT,
        "triage": triage(),
        "enrichment": {
            "status": "ok",
            "abuse_score": 97,
            "total_reports": 300,
            "country": "RU",
            "isp": "x",
        },
        "attack": {"id": "T1110", "name": "Brute Force", "tactic": "Credential Access"},
    }
    report = node(state)["report"]
    assert "# Incident Report - Alert #1" in report
    assert "abuse score 97/100" in report
    assert "T1110" in report
    assert "## Recommended Actions" in report


def test_pipeline_uses_report_chain():
    def fake_chain(_prompt):
        return triage()

    def fake_lookup(_ip):
        return {"status": "skipped", "reason": "test"}

    def fake_report(_prompt):
        return ReportContent(
            summary="stub summary", recommended_actions=["Block the IP"]
        )

    graph = build_pipeline(
        chain=RunnableLambda(fake_chain),
        lookup=fake_lookup,
        report_chain=RunnableLambda(fake_report),
    )
    report = graph.invoke({"alert": ALERT})["report"]
    assert "stub summary" in report
    assert "1. Block the IP" in report
    
    
def test_report_works_without_alert_id():
    node = make_report_node()
    alert = {k: v for k, v in ALERT.items() if k != "id"}
    state = {
        "alert": alert,
        "triage": triage(),
        "enrichment": {"status": "skipped", "reason": "test"},
        "attack": None,
    }
    report = node(state)["report"]
    assert report.startswith("# Incident Report\n")