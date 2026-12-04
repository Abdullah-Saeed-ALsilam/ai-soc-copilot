from scripts.generate_logs import generate


def test_generate_returns_requested_count():
    assert len(generate(50)) == 50


def test_alert_has_required_fields():
    alert = generate(1)[0]
    for field in ["id", "timestamp", "source_ip", "message", "true_label"]:
        assert field in alert