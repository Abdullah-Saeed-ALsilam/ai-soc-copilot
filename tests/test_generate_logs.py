from scripts.generate_logs import SCENARIOS, generate


def test_generate_returns_requested_count():
    assert len(generate(50)) == 50


def test_alert_has_required_fields():
    alert = generate(1)[0]
    for field in ["id", "timestamp", "source_ip", "message", "true_label"]:
        assert field in alert


def test_source_ip_matches_message():
    for alert in generate(300):
        if "{ip}" in next(
            s["msg"] for s in SCENARIOS if s["type"] == alert["true_type"]
        ):
            assert alert["source_ip"] in alert["message"]


def test_external_ips_use_documentation_ranges():
    for alert in generate(300):
        ip = alert["source_ip"]
        assert ip.startswith(("10.0.", "203.0.113.", "198.51.100.", "192.0.2."))


def test_seed_makes_output_reproducible():
    first = [a["message"] for a in generate(40, seed=7)]
    second = [a["message"] for a in generate(40, seed=7)]
    assert first == second