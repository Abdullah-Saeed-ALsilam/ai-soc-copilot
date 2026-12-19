import json
import sys
import time

from agents.pipeline import build_pipeline


def main(limit: int = 10) -> None:
    with open("data/alerts.json") as f:
        alerts = json.load(f)[:limit]

    graph = build_pipeline()
    correct = 0
    for alert in alerts:
        state = graph.invoke({"alert": alert})
        result = state["triage"]
        intel = state["enrichment"]
        attack = state["attack"]
        score = intel.get("abuse_score", intel["status"])
        technique = attack["id"] if attack else "-"
        match = result.verdict == alert["true_label"]
        correct += match
        print(
            f"#{alert['id']:>2} {'OK ' if match else 'MISS'} "
            f"{result.verdict:<9} {result.severity:<8} {result.category:<22} "
            f"abuse={score!s:<8} {technique:<10} | {alert['message'][:40]}"
        )
        time.sleep(1)

    print(f"\nVerdict accuracy: {correct}/{len(alerts)}")


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 10)