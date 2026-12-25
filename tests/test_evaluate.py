from scripts.evaluate import metrics, render


def row(true, pred, rid=1, scenario="x"):
    return {"id": rid, "type": scenario, "true": true, "pred": pred, "message": "m"}


def test_metrics_counts_all_four_cells():
    rows = [
        row("malicious", "malicious"),
        row("malicious", "benign"),
        row("benign", "malicious"),
        row("benign", "benign"),
        row("benign", "benign"),
    ]
    m = metrics(rows)
    assert (m["tp"], m["fn"], m["fp"], m["tn"]) == (1, 1, 1, 2)
    assert m["accuracy"] == 0.6
    assert m["recall"] == 0.5
    assert m["precision"] == 0.5
    assert abs(m["fpr"] - 1 / 3) < 1e-9


def test_metrics_handles_empty_input():
    assert metrics([])["accuracy"] == 0.0


def test_render_lists_misclassified_alerts():
    rows = [row("malicious", "benign", rid=7, scenario="slow_bruteforce")]
    text = render(rows, metrics(rows), "model-x", 42)
    assert "#7 (slow_bruteforce)" in text
    assert "synthetic" in text