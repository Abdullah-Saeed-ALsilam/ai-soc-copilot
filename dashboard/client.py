import os

import pandas as pd
import requests

DEFAULT_API_URL = os.getenv("API_URL", "http://127.0.0.1:8000")
SEVERITY_ORDER = ["low", "medium", "high", "critical"]
TABLE_COLUMNS = [
    "id",
    "timestamp",
    "source_ip",
    "verdict",
    "severity",
    "category",
    "attack_id",
    "message",
]


def health(base_url: str) -> bool:
    try:
        resp = requests.get(f"{base_url}/health", timeout=3)
        return resp.status_code == 200
    except requests.RequestException:
        return False


def fetch_alerts(
    base_url: str,
    verdict: str | None = None,
    severity: str | None = None,
    limit: int = 100,
) -> list[dict]:
    params: dict = {"limit": limit}
    if verdict:
        params["verdict"] = verdict
    if severity:
        params["severity"] = severity
    resp = requests.get(f"{base_url}/alerts", params=params, timeout=10)
    resp.raise_for_status()
    return resp.json()


def fetch_stats(base_url: str) -> dict:
    resp = requests.get(f"{base_url}/stats", timeout=10)
    resp.raise_for_status()
    return resp.json()


def submit_alert(base_url: str, alert: dict) -> dict:
    resp = requests.post(f"{base_url}/alerts", json=alert, timeout=120)
    resp.raise_for_status()
    return resp.json()


def alerts_to_frame(alerts: list[dict]) -> pd.DataFrame:
    frame = pd.DataFrame(alerts, columns=TABLE_COLUMNS)
    frame["attack_id"] = frame["attack_id"].fillna("-")
    return frame


def severity_series(stats: dict) -> pd.Series:
    counts = stats.get("by_severity", {})
    return pd.Series({level: counts.get(level, 0) for level in SEVERITY_ORDER})