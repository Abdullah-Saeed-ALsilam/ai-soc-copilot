import pytest

from agents.triage import TriageResult
from storage.db import connect, get_alert, list_alerts, save_result, stats


@pytest.fixture
def conn(tmp_path):
    return connect(tmp_path / "test.db")


def make_state(verdict="malicious", category="brute_force", severity="high"):
    return {
        "triage": TriageResult(
            verdict=verdict,
            category=category,
            severity=severity,
            reasoning="stub",
        ),
        "enrichment": {"status": "ok", "abuse_score": 97},
        "attack": (
            {"id": "T1110", "name": "Brute Force", "tactic": "Credential Access"}
            if verdict == "malicious"
            else None
        ),
        "report": "# Report" if verdict == "malicious" else None,
    }


ALERT = {
    "timestamp": "2026-12-19T10:00:00",
    "source_ip": "203.0.113.45",
    "message": "147 failed SSH logins for root from 203.0.113.45 in 2 minutes",
    "true_label": "malicious",
}


def test_save_and_get_roundtrip(conn):
    alert_id = save_result(conn, ALERT, make_state())
    row = get_alert(conn, alert_id)
    assert row["verdict"] == "malicious"
    assert row["attack_id"] == "T1110"
    assert row["enrichment"]["abuse_score"] == 97
    assert row["report"] == "# Report"


def test_get_missing_alert_returns_none(conn):
    assert get_alert(conn, 999) is None


def test_list_filters_by_verdict(conn):
    save_result(conn, ALERT, make_state())
    save_result(
        conn,
        ALERT,
        make_state("benign", "vulnerability_scan", "low"),
    )
    assert len(list_alerts(conn)) == 2
    assert len(list_alerts(conn, verdict="malicious")) == 1
    assert len(list_alerts(conn, severity="low")) == 1


def test_stats_counts(conn):
    save_result(conn, ALERT, make_state())
    save_result(conn, ALERT, make_state())
    save_result(
        conn,
        ALERT,
        make_state("benign", "vulnerability_scan", "low"),
    )
    result = stats(conn)
    assert result["total"] == 3
    assert result["by_verdict"] == {"malicious": 2, "benign": 1}
    assert result["malicious_by_category"] == {"brute_force": 2}

def test_clear_all_resets_ids(conn):
    from storage.db import clear_all

    save_result(conn, ALERT, make_state())
    clear_all(conn)
    assert save_result(conn, ALERT, make_state()) == 1