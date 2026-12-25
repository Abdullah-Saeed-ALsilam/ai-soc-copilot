import os
import sys
import time
from collections import Counter
from pathlib import Path

from agents.triage import build_graph
from scripts.generate_logs import generate

REPORT_PATH = Path("docs/evaluation.md")

EXPECTED_CATEGORY = {
    "ssh_bruteforce": "brute_force",
    "slow_bruteforce": "brute_force",
    "successful_after_failures": "brute_force",
    "port_scan": "port_scan",
    "internal_lateral_scan": "port_scan",
    "suspicious_powershell": "suspicious_powershell",
    "powershell_download": "suspicious_powershell",
}


def metrics(rows: list[dict]) -> dict:
    tp = sum(1 for r in rows if r["true"] == "malicious" and r["pred"] == "malicious")
    tn = sum(1 for r in rows if r["true"] == "benign" and r["pred"] == "benign")
    fp = sum(1 for r in rows if r["true"] == "benign" and r["pred"] == "malicious")
    fn = sum(1 for r in rows if r["true"] == "malicious" and r["pred"] == "benign")
    total = len(rows)
    return {
        "tp": tp,
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "accuracy": (tp + tn) / total if total else 0.0,
        "precision": tp / (tp + fp) if tp + fp else 0.0,
        "recall": tp / (tp + fn) if tp + fn else 0.0,
        "fpr": fp / (fp + tn) if fp + tn else 0.0,
    }


def category_accuracy(rows: list[dict]) -> tuple[int, int] | None:
    scored = [
        r for r in rows if r["type"] in EXPECTED_CATEGORY and r.get("pred_category")
    ]
    if not scored:
        return None
    correct = sum(
        1 for r in scored if r["pred_category"] == EXPECTED_CATEGORY[r["type"]]
    )
    return correct, len(scored)


def render(rows: list[dict], m: dict, model: str, seed: int) -> str:
    by_type: dict[str, Counter] = {}
    for r in rows:
        counter = by_type.setdefault(r["type"], Counter())
        counter["total"] += 1
        counter["correct"] += int(r["true"] == r["pred"])

    lines = [
        "# Evaluation",
        "",
        f"- Alerts: {len(rows)} synthetic alerts (seed {seed})",
        f"- Model: {model}",
        "- Scope: triage step only (no threat intel)",
        "- Data: synthetic and templated; real-world performance will differ",
        "",
        "## Results",
        f"- Accuracy: {m['accuracy']:.1%}",
        f"- Precision: {m['precision']:.1%}",
        f"- Recall (detection rate): {m['recall']:.1%}",
        f"- False positive rate: {m['fpr']:.1%}",
    ]
    cat = category_accuracy(rows)
    if cat:
        lines.append(f"- Category accuracy (malicious scenarios): {cat[0]}/{cat[1]}")
    lines += [
        "",
        "## Confusion matrix",
        "| | Predicted malicious | Predicted benign |",
        "|---|---|---|",
        f"| **Actually malicious** | {m['tp']} | {m['fn']} |",
        f"| **Actually benign** | {m['fp']} | {m['tn']} |",
        "",
        "## Accuracy by scenario",
        "| Scenario | Correct | Total |",
        "|---|---|---|",
    ]
    for scenario, counter in sorted(by_type.items()):
        lines.append(f"| {scenario} | {counter['correct']} | {counter['total']} |")

    misses = [r for r in rows if r["true"] != r["pred"]]
    lines += ["", "## Misclassified alerts"]
    if misses:
        for r in misses:
            lines.append(
                f"- #{r['id']} ({r['type']}): expected {r['true']}, "
                f"predicted {r['pred']}. `{r['message']}`"
            )
    else:
        lines.append("None.")
    return "\n".join(lines) + "\n"


def main(count: int = 100, seed: int = 42) -> None:
    model = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite")
    alerts = generate(count, seed=seed)
    graph = build_graph()
    rows = []
    for alert in alerts:
        result = graph.invoke({"alert": alert})["triage"]
        rows.append({
            "id": alert["id"],
            "type": alert["true_type"],
            "true": alert["true_label"],
            "pred": result.verdict,
            "pred_category": result.category,
            "message": alert["message"],
        })
        print(f"#{alert['id']:>3} {alert['true_type']:<26} -> {result.verdict}")
        time.sleep(1)

    m = metrics(rows)
    REPORT_PATH.parent.mkdir(exist_ok=True)
    REPORT_PATH.write_text(render(rows, m, model, seed), encoding="utf-8")
    print(
        f"\nAccuracy {m['accuracy']:.1%} | recall {m['recall']:.1%} | "
        f"false positive rate {m['fpr']:.1%}"
    )
    print(f"Report written to {REPORT_PATH}")


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 100)