import json
import sys
import time
from pathlib import Path

from agents.pipeline import build_pipeline


def main(limit: int = 10) -> None:
    with open("data/alerts.json") as f:
        alerts = json.load(f)[:limit]

    Path("reports").mkdir(exist_ok=True)
    graph = build_pipeline()
    correct = 0
    reports = 0
    for alert in alerts:
        state = graph.invoke({"alert": alert})
        result = state["triage"]
        intel = state["enrichment"]
        attack = state["attack"]
        score = intel.get("abuse_score", intel["status"])
        technique = attack["id"] if attack else "-"
        match = result.verdict == alert["true_label"]
        correct += match
        if state["report"]:
            Path(f"reports/alert_{alert['id']}.md").write_text(
                state["report"], encoding="utf-8"
            )
            reports += 1
        print(
            f"#{alert['id']:>2} {'OK ' if match else 'MISS'} "
            f"{result.verdict:<9} {result.severity:<8} {result.category:<22} "
            f"abuse={score!s:<8} {technique:<10} "
            f"{'report' if state['report'] else '-':<7}| {alert['message'][:35]}"
        )
        time.sleep(1)

    print(f"\nVerdict accuracy: {correct}/{len(alerts)}")
    print(f"Reports written to reports/: {reports}")


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 10)