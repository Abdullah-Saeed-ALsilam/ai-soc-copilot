import os

from pydantic import BaseModel, Field

REPORT_PROMPT = """You are a SOC analyst writing an incident report.
Write a short summary for a SOC manager and a list of concrete response steps.
Use only the facts below. Do not invent IPs, users, hosts or numbers.
ATT&CK IDs like T1059.001 are techniques; tactics are names like Execution. Never call an ID a tactic.
"""

FALLBACK_ACTIONS = {
    "brute_force": [
        "Block the source IP at the firewall",
        "Enforce MFA and an account lockout policy",
        "Review other logins from the same IP",
    ],
    "port_scan": [
        "Block or rate-limit the source IP",
        "Review exposed services on the targeted host",
        "Check firewall and IDS logs for follow-up activity",
    ],
    "suspicious_powershell": [
        "Isolate the affected host from the network",
        "Collect and decode the PowerShell command for analysis",
        "Reset credentials of the user involved",
    ],
}
DEFAULT_ACTIONS = [
    "Investigate the affected host",
    "Escalate to a Tier-2 analyst",
]


class ReportContent(BaseModel):
    summary: str = Field(description="Two or three sentences for a SOC manager")
    recommended_actions: list[str] = Field(
        description="3 to 5 short, concrete response steps"
    )


def build_report_llm():
    from langchain_google_genai import ChatGoogleGenerativeAI

    model = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite")
    llm = ChatGoogleGenerativeAI(model=model)
    return llm.with_structured_output(ReportContent)


def fallback_content(triage) -> ReportContent:
    return ReportContent(
        summary=triage.reasoning,
        recommended_actions=FALLBACK_ACTIONS.get(triage.category, DEFAULT_ACTIONS),
    )


def intel_line(enrichment: dict) -> str:
    if enrichment.get("status") == "ok":
        return (
            f"abuse score {enrichment['abuse_score']}/100, "
            f"{enrichment['total_reports']} reports, "
            f"country {enrichment['country']}, ISP {enrichment['isp']}"
        )
    reason = enrichment.get("reason", enrichment.get("status", "unknown"))
    return f"not available ({reason})"


def attack_line(attack: dict | None) -> str:
    if not attack:
        return "No technique mapped"
    return f"{attack['id']} {attack['name']} (Tactic: {attack['tactic']})"


def build_prompt(alert, triage, enrichment, attack) -> str:
    return (
        f"{REPORT_PROMPT}\n"
        f"- Alert message: {alert['message']}\n"
        f"- Source IP: {alert['source_ip']}\n"
        f"- Time: {alert['timestamp']}\n"
        f"- Category: {triage.category}\n"
        f"- Severity: {triage.severity}\n"
        f"- Triage reasoning: {triage.reasoning}\n"
        f"- Threat intel: {intel_line(enrichment)}\n"
        f"- ATT&CK: {attack_line(attack)}\n"
    )


def render_report(alert, triage, enrichment, attack, content) -> str:
    lines = [
               (
            f"# Incident Report - Alert #{alert['id']}"
            if "id" in alert
            else "# Incident Report"
        ),
        "",
        f"- **Severity:** {triage.severity.upper()}",
        f"- **Category:** {triage.category}",
        f"- **Detected:** {alert['timestamp']}",
        f"- **Source IP:** {alert['source_ip']}",
        "",
        "## Summary",
        content.summary,
        "",
        "## Evidence",
        f"- Alert message: {alert['message']}",
        f"- Analyst reasoning: {triage.reasoning}",
        f"- Threat intel: {intel_line(enrichment)}",
        "",
        "## MITRE ATT&CK",
        f"- {attack_line(attack)}",
        "",
        "## Recommended Actions",
    ]
    lines += [f"{i}. {a}" for i, a in enumerate(content.recommended_actions, 1)]
    return "\n".join(lines) + "\n"


def make_report_node(chain=None):
    def report_node(state: dict) -> dict:
        triage = state["triage"]
        if triage.verdict != "malicious":
            return {"report": None}
        alert = state["alert"]
        enrichment = state.get("enrichment") or {}
        attack = state.get("attack")
        if chain is None:
            content = fallback_content(triage)
        else:
            content = chain.invoke(build_prompt(alert, triage, enrichment, attack))
        return {"report": render_report(alert, triage, enrichment, attack, content)}

    return report_node