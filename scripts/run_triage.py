import json
import sys
import time

from agents.triage import build_graph


def main(limit: int = 10) -> None:
    with open("data/alerts.json") as f:
        alerts = json.load(f)[:limit]

    graph = build_graph()
    correct = 0
    for alert in alerts:
        result = graph.invoke({"alert": alert})["triage"]
        match = result.verdict == alert["true_label"]
        correct += match
        print(
            f"#{alert['id']:>2} {'OK ' if match else 'MISS'} "
            f"{result.verdict:<9} {result.severity:<8} {result.category:<20} "
            f"| {alert['message'][:60]}"
        )
        time.sleep(1)

    print(f"\nVerdict accuracy: {correct}/{len(alerts)}")


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 10)