import sqlite3
from contextlib import asynccontextmanager
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Query
from pydantic import BaseModel, Field

from agents.pipeline import build_pipeline
from storage.db import connect, get_alert, list_alerts, save_result, stats


class AlertIn(BaseModel):
    timestamp: str = Field(examples=["2026-12-20T10:00:00"])
    source_ip: str = Field(examples=["203.0.113.45"])
    message: str = Field(
        examples=["147 failed SSH logins for root from 203.0.113.45 in 2 minutes"]
    )


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.graph = None
    yield


app = FastAPI(
    title="AI SOC Analyst Copilot",
    description="Triage, enrich, map to MITRE ATT&CK and report on security alerts.",
    version="1.0.0",
    lifespan=lifespan,
)


def get_conn():
    conn = connect()
    try:
        yield conn
    finally:
        conn.close()


def get_graph():
    if app.state.graph is None:
        app.state.graph = build_pipeline()
    return app.state.graph


Conn = Annotated[sqlite3.Connection, Depends(get_conn)]
Graph = Annotated[object, Depends(get_graph)]


def public(row: dict) -> dict:
    """Drop fields that exist only for evaluation."""
    return {k: v for k, v in row.items() if k != "true_label"}


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


@app.post("/alerts", status_code=201)
def submit_alert(alert: AlertIn, conn: Conn, graph: Graph) -> dict:
    data = alert.model_dump()
    state = graph.invoke({"alert": data})
    alert_id = save_result(conn, data, state)
    return public(get_alert(conn, alert_id))


@app.get("/alerts")
def read_alerts(
    conn: Conn,
    verdict: str | None = Query(default=None, pattern="^(malicious|benign)$"),
    severity: str | None = Query(default=None, pattern="^(low|medium|high|critical)$"),
    limit: int = Query(default=50, ge=1, le=500),
) -> list[dict]:
    rows = list_alerts(conn, verdict=verdict, severity=severity, limit=limit)
    return [public(r) for r in rows]


@app.get("/alerts/{alert_id}")
def read_alert(alert_id: int, conn: Conn) -> dict:
    row = get_alert(conn, alert_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    return public(row)


@app.get("/alerts/{alert_id}/report")
def read_report(alert_id: int, conn: Conn) -> dict:
    row = get_alert(conn, alert_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    if not row["report"]:
        raise HTTPException(status_code=404, detail="No report for this alert")
    return {"alert_id": alert_id, "report": row["report"]}


@app.get("/stats")
def read_stats(conn: Conn) -> dict:
    return stats(conn)