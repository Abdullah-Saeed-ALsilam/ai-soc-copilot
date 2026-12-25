import pytest
from fastapi.testclient import TestClient
from langchain_core.runnables import RunnableLambda

import api.main as api_main
from agents.pipeline import build_pipeline
from agents.triage import TriageResult
from storage import db

ALERT = {
    "timestamp": "2026-12-20T10:00:00",
    "source_ip": "203.0.113.45",
    "message": "147 failed SSH logins for root from 203.0.113.45 in 2 minutes",
}


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "api.db")
    monkeypatch.setattr(
        api_main, "connect", lambda: db.connect(tmp_path / "api.db")
    )

    def fake_chain(_prompt):
        return TriageResult(
            verdict="malicious",
            category="brute_force",
            severity="high",
            reasoning="stub",
        )

    graph = build_pipeline(
        chain=RunnableLambda(fake_chain),
        lookup=lambda _ip: {"status": "skipped", "reason": "test"},
        report_chain=None,
    )
    with TestClient(api_main.app) as test_client:
        api_main.app.state.graph = graph
        yield test_client


def test_health(client):
    assert client.get("/health").json() == {"status": "ok"}


def test_submit_and_read_back(client):
    created = client.post("/alerts", json=ALERT)
    assert created.status_code == 201
    body = created.json()
    assert body["verdict"] == "malicious"
    assert body["attack_id"] == "T1110"

    fetched = client.get(f"/alerts/{body['id']}")
    assert fetched.status_code == 200
    assert fetched.json()["source_ip"] == "203.0.113.45"


def test_report_endpoint(client):
    alert_id = client.post("/alerts", json=ALERT).json()["id"]
    report = client.get(f"/alerts/{alert_id}/report").json()["report"]
    assert "# Incident Report" in report


def test_unknown_alert_returns_404(client):
    assert client.get("/alerts/999").status_code == 404
    assert client.get("/alerts/999/report").status_code == 404


def test_filters_and_stats(client):
    client.post("/alerts", json=ALERT)
    assert len(client.get("/alerts?verdict=malicious").json()) == 1
    assert client.get("/alerts?verdict=benign").json() == []
    assert client.get("/stats").json()["total"] == 1


def test_invalid_filter_is_rejected(client):
    assert client.get("/alerts?verdict=banana").status_code == 422


def test_invalid_body_is_rejected(client):
    assert client.post("/alerts", json={"message": "x"}).status_code == 422