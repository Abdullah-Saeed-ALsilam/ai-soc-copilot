import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pandas as pd
import requests
import streamlit as st

from dashboard.client import (
    DEFAULT_API_URL,
    SEVERITY_ORDER,
    alerts_to_frame,
    fetch_alerts,
    fetch_stats,
    health,
    severity_series,
    submit_alert,
)

st.set_page_config(page_title="AI SOC Analyst Copilot", layout="wide")
st.title("AI SOC Analyst Copilot")
st.caption("Triage, threat intel enrichment, MITRE ATT&CK mapping and incident reports")

with st.sidebar:
    st.header("Settings")
    api_url = st.text_input("API URL", DEFAULT_API_URL)
    verdict = st.selectbox("Verdict", ["all", "malicious", "benign"])
    severity = st.selectbox("Severity", ["all", *SEVERITY_ORDER])
    limit = st.slider("Max alerts", 10, 500, 100, step=10)
    st.button("Refresh")

if not health(api_url):
    st.error(
        f"Cannot reach the API at {api_url}. "
        "Start it with: uvicorn api.main:app --reload"
    )
    st.stop()

stats = fetch_stats(api_url)
alerts = fetch_alerts(
    api_url,
    verdict=None if verdict == "all" else verdict,
    severity=None if severity == "all" else severity,
    limit=limit,
)
frame = alerts_to_frame(alerts)

by_verdict = stats.get("by_verdict", {})
col1, col2, col3 = st.columns(3)
col1.metric("Total alerts", stats.get("total", 0))
col2.metric("Malicious", by_verdict.get("malicious", 0))
col3.metric("Benign", by_verdict.get("benign", 0))

st.subheader("Severity")
sev = severity_series(stats)
for column, level in zip(st.columns(len(sev)), sev.index, strict=True):
    column.metric(level.capitalize(), int(sev[level]))

left, right = st.columns(2)
with left:
    st.subheader("Malicious alerts by category")
    categories = stats.get("malicious_by_category", {})
    if categories:
        st.bar_chart(pd.Series(categories))
    else:
        st.info("No malicious alerts yet.")
with right:
    st.subheader("MITRE ATT&CK techniques (current filter)")
    techniques = frame.loc[frame["attack_id"] != "-", "attack_id"].value_counts()
    if not techniques.empty:
        st.bar_chart(techniques)
    else:
        st.info("No techniques in the current selection.")

st.subheader("Alerts")
st.dataframe(frame, hide_index=True)

st.subheader("Alert details and incident report")
if frame.empty:
    st.info("No alerts match the current filters.")
else:
    selected = st.selectbox("Alert ID", frame["id"].tolist())
    detail = next(a for a in alerts if a["id"] == selected)
    info_col, intel_col = st.columns(2)
    with info_col:
        st.write(f"**Verdict:** {detail['verdict']} ({detail['severity']})")
        st.write(f"**Category:** {detail['category']}")
        st.write(f"**Reasoning:** {detail['reasoning']}")
    with intel_col:
        st.write("**Threat intel**")
        st.json(detail["enrichment"])
    if detail["report"]:
        st.markdown(detail["report"])
    else:
        st.info("No report: this alert was classified as benign.")

with st.expander("Submit a new alert"):
    with st.form("submit_alert"):
        timestamp = st.text_input(
            "Timestamp", datetime.now().isoformat(timespec="seconds")
        )
        source_ip = st.text_input("Source IP", "203.0.113.45")
        message = st.text_area(
            "Message",
            "147 failed SSH logins for root from 203.0.113.45 in 2 minutes",
        )
        submitted = st.form_submit_button("Analyze")
    if submitted:
        with st.spinner("Running the pipeline..."):
            try:
                result = submit_alert(
                    api_url,
                    {
                        "timestamp": timestamp,
                        "source_ip": source_ip,
                        "message": message,
                    },
                )
            except requests.RequestException as exc:
                st.error(f"Request failed: {exc}")
            else:
                st.success(
                    f"Alert #{result['id']}: {result['verdict']} "
                    f"({result['severity']}). Press Refresh to update the tables."
                )
                st.markdown(result["report"] or "No report (benign alert).")