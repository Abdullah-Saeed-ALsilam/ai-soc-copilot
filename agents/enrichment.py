import ipaddress
import os

import requests
from dotenv import load_dotenv

load_dotenv()

ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"


def is_private(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return True


def lookup_ip(ip: str, api_key: str | None = None, timeout: int = 10) -> dict:
    if is_private(ip):
        return {"status": "skipped", "reason": "private or invalid IP"}

    api_key = api_key or os.getenv("ABUSEIPDB_API_KEY")
    if not api_key:
        return {"status": "skipped", "reason": "no API key"}

    try:
        resp = requests.get(
            ABUSEIPDB_URL,
            headers={"Key": api_key, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 90},
            timeout=timeout,
        )
        resp.raise_for_status()
        data = resp.json()["data"]
    except (requests.RequestException, KeyError, ValueError) as exc:
        return {"status": "error", "reason": type(exc).__name__}

    return {
        "status": "ok",
        "abuse_score": data.get("abuseConfidenceScore"),
        "total_reports": data.get("totalReports"),
        "country": data.get("countryCode"),
        "isp": data.get("isp"),
    }


def make_enrichment_node(lookup=lookup_ip):
    def enrichment_node(state: dict) -> dict:
        return {"enrichment": lookup(state["alert"]["source_ip"])}

    return enrichment_node