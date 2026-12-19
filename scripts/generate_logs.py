import json
import random
from datetime import datetime, timedelta
from pathlib import Path

SCENARIOS = [
    {"type": "ssh_bruteforce", "msg": "{n} failed SSH logins for root from {ip} in 2 minutes", "label": "malicious"},
    {"type": "port_scan", "msg": "Host {ip} probed {n} ports on 10.0.0.5 in 30 seconds", "label": "malicious"},
    {"type": "suspicious_powershell", "msg": "PowerShell executed with -EncodedCommand on WS-{n} by user admin", "label": "malicious"},
    {"type": "failed_login_benign", "msg": "User ahmed failed login {n} times then succeeded from {ip}", "label": "benign"},
    {"type": "scheduled_scan_benign", "msg": "Internal vulnerability scanner {ip} scanned {n} ports (scheduled)", "label": "benign"},
]


def random_ip(internal: bool = False) -> str:
    if internal:
        return f"10.0.{random.randint(0, 5)}.{random.randint(2, 254)}"
    return ".".join(str(random.randint(1, 254)) for _ in range(4))


def generate(count: int = 50) -> list[dict]:
    alerts = []
    start = datetime.now() - timedelta(hours=24)
    for i in range(count):
        s = random.choice(SCENARIOS)
        internal = s["label"] == "benign" or s["type"] == "suspicious_powershell"
        ip = random_ip(internal)
        alerts.append({
            "id": i + 1,
            "timestamp": (start + timedelta(minutes=i * 28)).isoformat(timespec="seconds"),
            "source_ip": ip,
            "message": s["msg"].format(n=random.randint(5, 200), ip=ip),
            "true_type": s["type"],
            "true_label": s["label"],
        })
    return alerts


if __name__ == "__main__":
    Path("data").mkdir(exist_ok=True)
    data = generate(50)
    with open("data/alerts.json", "w") as f:
        json.dump(data, f, indent=2)
    print(f"Generated {len(data)} alerts -> data/alerts.json")