import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path

DB_PATH = Path("data/soc.db")

SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    message TEXT NOT NULL,
    true_label TEXT
);
CREATE TABLE IF NOT EXISTS results (
    alert_id INTEGER PRIMARY KEY REFERENCES alerts(id),
    verdict TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    reasoning TEXT,
    enrichment TEXT,
    attack_id TEXT,
    attack_name TEXT,
    tactic TEXT,
    report TEXT,
    created_at TEXT NOT NULL
);
"""

QUERY = """
SELECT a.id, a.timestamp, a.source_ip, a.message, a.true_label,
       r.verdict, r.category, r.severity, r.reasoning, r.enrichment,
       r.attack_id, r.attack_name, r.tactic, r.report, r.created_at
FROM alerts a JOIN results r ON r.alert_id = a.id
"""


def connect(path: Path | str = DB_PATH) -> sqlite3.Connection:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    return conn


def clear_all(conn: sqlite3.Connection) -> None:
    with conn:
        conn.execute("DELETE FROM results")
        conn.execute("DELETE FROM alerts")
        conn.execute("DELETE FROM sqlite_sequence")


def save_result(conn: sqlite3.Connection, alert: dict, state: dict) -> int:
    triage = state["triage"]
    attack = state.get("attack") or {}
    with conn:
        cur = conn.execute(
            "INSERT INTO alerts (timestamp, source_ip, message, true_label) "
            "VALUES (?, ?, ?, ?)",
            (
                alert["timestamp"],
                alert["source_ip"],
                alert["message"],
                alert.get("true_label"),
            ),
        )
        alert_id = cur.lastrowid
        conn.execute(
            "INSERT INTO results (alert_id, verdict, category, severity, reasoning, "
            "enrichment, attack_id, attack_name, tactic, report, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                alert_id,
                triage.verdict,
                triage.category,
                triage.severity,
                triage.reasoning,
                json.dumps(state.get("enrichment") or {}),
                attack.get("id"),
                attack.get("name"),
                attack.get("tactic"),
                state.get("report"),
                datetime.now(UTC).isoformat(timespec="seconds"),
            ),
        )
    return alert_id


def _row_to_dict(row: sqlite3.Row) -> dict:
    data = dict(row)
    data["enrichment"] = json.loads(data["enrichment"] or "{}")
    return data


def get_alert(conn: sqlite3.Connection, alert_id: int) -> dict | None:
    row = conn.execute(QUERY + " WHERE a.id = ?", (alert_id,)).fetchone()
    return _row_to_dict(row) if row else None


def list_alerts(
    conn: sqlite3.Connection,
    verdict: str | None = None,
    severity: str | None = None,
    limit: int = 100,
) -> list[dict]:
    sql = QUERY + " WHERE 1=1"
    params: list = []
    if verdict:
        sql += " AND r.verdict = ?"
        params.append(verdict)
    if severity:
        sql += " AND r.severity = ?"
        params.append(severity)
    sql += " ORDER BY a.id DESC LIMIT ?"
    params.append(limit)
    return [_row_to_dict(r) for r in conn.execute(sql, params).fetchall()]


def stats(conn: sqlite3.Connection) -> dict:
    def counts(column: str, where: str = "") -> dict:
        rows = conn.execute(
            f"SELECT {column} AS k, COUNT(*) AS n FROM results {where} GROUP BY {column}"
        ).fetchall()
        return {r["k"]: r["n"] for r in rows}

    total = conn.execute("SELECT COUNT(*) FROM results").fetchone()[0]
    return {
        "total": total,
        "by_verdict": counts("verdict"),
        "by_severity": counts("severity"),
        "malicious_by_category": counts("category", "WHERE verdict = 'malicious'"),
    }