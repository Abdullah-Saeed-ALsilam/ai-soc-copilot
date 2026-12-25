import json
import random
from datetime import datetime, timedelta
from pathlib import Path

EXTERNAL_RANGES = ["203.0.113", "198.51.100", "192.0.2"]

SCENARIOS = [
    # Clear malicious
    {"type": "ssh_bruteforce", "label": "malicious", "scope": "external",
     "msg": "{n} failed SSH logins for root from {ip} in 2 minutes", "n": (50, 200)},
    {"type": "port_scan", "label": "malicious", "scope": "external",
     "msg": "Host {ip} probed {n} ports on 10.0.0.5 in 30 seconds", "n": (100, 400)},
    {"type": "suspicious_powershell", "label": "malicious", "scope": "internal",
     "msg": "PowerShell executed with -EncodedCommand on WS-{n} by user admin",
     "n": (1, 200)},
    # Clear benign
    {"type": "failed_login_benign", "label": "benign", "scope": "internal",
     "msg": "User ahmed failed login {n} times then succeeded from {ip}", "n": (2, 5)},
    {"type": "scheduled_scan_benign", "label": "benign", "scope": "internal",
     "msg": "Internal vulnerability scanner {ip} scanned {n} ports (scheduled)",
     "n": (20, 150)},
    # Hard malicious: no alarming wording
    {"type": "slow_bruteforce", "label": "malicious", "scope": "external",
     "msg": "{n} failed SSH logins for admin from {ip} over 6 hours", "n": (12, 30)},
    {"type": "successful_after_failures", "label": "malicious", "scope": "external",
     "msg": "Successful SSH login for root from {ip} after {n} failed attempts",
     "n": (15, 60)},
    {"type": "internal_lateral_scan", "label": "malicious", "scope": "internal",
     "msg": "Host {ip} connected to {n} different internal hosts on port 445 in 5 minutes",
     "n": (30, 120)},
    {"type": "powershell_download", "label": "malicious", "scope": "internal",
     "msg": "PowerShell on WS-{n} downloaded and executed a script from an external URL",
     "n": (1, 200)},
    # Hard benign: noisy or unusual, no explanation in the text
    {"type": "admin_script_benign", "label": "benign", "scope": "internal",
     "msg": "PowerShell executed maintenance.ps1 on WS-{n} by user it_admin",
     "n": (1, 200)},
    {"type": "user_typo_burst", "label": "benign", "scope": "internal",
     "msg": "User sara failed login {n} times in 1 minute then succeeded from {ip}",
     "n": (6, 10)},
    {"type": "monitoring_probe", "label": "benign", "scope": "internal",
     "msg": "Host {ip} checked port 443 on 10.0.0.5 every 30 seconds for {n} minutes",
     "n": (5, 60)},
    {"type": "background_noise", "label": "benign", "scope": "external",
     "msg": "Host {ip} attempted 1 connection to port 22 on 10.0.0.5, blocked by firewall",
     "n": (1, 1)},
]


def random_ip(internal: bool = False) -> str:
    if internal:
        return f"10.0.{random.randint(0, 5)}.{random.randint(2, 254)}"
    return f"{random.choice(EXTERNAL_RANGES)}.{random.randint(1, 254)}"


def generate(count: int = 50, seed: int | None = None) -> list[dict]:
    rng_state = random.getstate()
    if seed is not None:
        random.seed(seed)
    alerts = []
    start = datetime.now() - timedelta(hours=24)
    for i in range(count):
        s = random.choice(SCENARIOS)
        ip = random_ip(s["scope"] == "internal")
        alerts.append({
            "id": i + 1,
            "timestamp": (start + timedelta(minutes=i * 28)).isoformat(timespec="seconds"),
            "source_ip": ip,
            "message": s["msg"].format(n=random.randint(*s["n"]), ip=ip),
            "true_type": s["type"],
            "true_label": s["label"],
        })
    if seed is not None:
        random.setstate(rng_state)
    return alerts


if __name__ == "__main__":
    Path("data").mkdir(exist_ok=True)
    count = 50
    data = generate(count)
    with open("data/alerts.json", "w") as f:
        json.dump(data, f, indent=2)
    print(f"Generated {len(data)} alerts -> data/alerts.json")