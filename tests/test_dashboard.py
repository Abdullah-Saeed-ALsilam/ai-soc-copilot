from dashboard.client import (
    SEVERITY_ORDER,
    TABLE_COLUMNS,
    alerts_to_frame,
    fetch_alerts,
    severity_series,
)


def test_alerts_to_frame_selects_columns_and_fills_technique():
    alerts = [
        {
            "id": 1,
            "timestamp": "2026-12-26T10:00:00",
            "source_ip": "10.0.0.5",
            "verdict": "benign",
            "severity": "low",
            "category": "failed_login",
            "attack_id": None,
            "message": "m",
            "report": None,
            "true_label": "benign",
        }
    ]
    frame = alerts_to_frame(alerts)
    assert list(frame.columns) == TABLE_COLUMNS
    assert frame.loc[0, "attack_id"] == "-"


def test_empty_alerts_give_empty_frame():
    frame = alerts_to_frame([])
    assert frame.empty
    assert "id" in frame.columns


def test_severity_series_is_ordered_and_zero_filled():
    series = severity_series({"by_severity": {"high": 2, "low": 1}})
    assert list(series.index) == SEVERITY_ORDER
    assert list(series.values) == [1, 0, 2, 0]


def test_fetch_alerts_sends_only_the_filters_that_are_set(monkeypatch):
    captured = {}

    class FakeResponse:
        def raise_for_status(self):
            return None

        def json(self):
            return []

    def fake_get(url, params=None, timeout=None):
        captured["url"] = url
        captured["params"] = params
        return FakeResponse()

    monkeypatch.setattr("dashboard.client.requests.get", fake_get)
    fetch_alerts("http://api", verdict="malicious", limit=5)
    assert captured["url"] == "http://api/alerts"
    assert captured["params"] == {"limit": 5, "verdict": "malicious"}