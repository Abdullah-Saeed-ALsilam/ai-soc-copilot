import os
from typing import Literal, TypedDict

from dotenv import load_dotenv
from langgraph.graph import END, START, StateGraph
from pydantic import BaseModel, Field

load_dotenv()

SYSTEM_PROMPT = """You are a Tier-1 SOC analyst. You receive one security alert.
Decide if it is malicious or benign, name the category, rate the severity,
and explain your reasoning in one or two sentences.

Guidelines:
- Many failed logins from an external IP in a short time suggest brute force.
- Many ports probed by an external host suggest a port scan.
- Encoded PowerShell commands are suspicious.
- Internal, scheduled, or authorized activity is usually benign.
- A user who fails a few times and then succeeds is usually benign.
- A high abuse score (above 50) from threat intelligence strongly suggests malicious.
"""


class TriageResult(BaseModel):
    verdict: Literal["malicious", "benign"]
    category: Literal[
        "brute_force",
        "port_scan",
        "suspicious_powershell",
        "vulnerability_scan",
        "failed_login",
        "other",
    ]
    severity: Literal["low", "medium", "high", "critical"]
    reasoning: str = Field(description="One or two sentences")


class AlertState(TypedDict, total=False):
    alert: dict
    enrichment: dict
    triage: TriageResult
    attack: dict | None
    report: str | None


def build_llm():
    from langchain_google_genai import ChatGoogleGenerativeAI

    model = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite")
    llm = ChatGoogleGenerativeAI(model=model)
    return llm.with_structured_output(TriageResult)


def make_triage_node(chain):
    def triage_node(state: AlertState) -> dict:
        alert = state["alert"]
        enrichment = state.get("enrichment") or {}
        intel = ""
        if enrichment.get("status") == "ok":
            intel = (
                f"- Reputation: abuse score {enrichment['abuse_score']}/100, "
                f"{enrichment['total_reports']} reports, "
                f"country {enrichment['country']}\n"
            )
        prompt = (
            f"{SYSTEM_PROMPT}\n"
            f"Alert:\n"
            f"- Timestamp: {alert['timestamp']}\n"
            f"- Source IP: {alert['source_ip']}\n"
            f"- Message: {alert['message']}\n"
            f"{intel}"
        )
        return {"triage": chain.invoke(prompt)}

    return triage_node


def build_graph(chain=None):
    if chain is None:
        chain = build_llm()
    graph = StateGraph(AlertState)
    graph.add_node("triage", make_triage_node(chain))
    graph.add_edge(START, "triage")
    graph.add_edge("triage", END)
    return graph.compile()