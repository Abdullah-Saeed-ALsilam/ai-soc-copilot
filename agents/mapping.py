import json
from pathlib import Path

MAP_PATH = Path(__file__).with_name("mitre_map.json")


def load_map(path: Path = MAP_PATH) -> dict:
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def map_to_attack(category: str, verdict: str, mapping: dict | None = None) -> dict | None:
    if verdict != "malicious":
        return None
    if mapping is None:
        mapping = load_map()
    return mapping.get(category)


def make_mapping_node(mapping: dict | None = None):
    def mapping_node(state: dict) -> dict:
        triage = state["triage"]
        return {"attack": map_to_attack(triage.category, triage.verdict, mapping)}

    return mapping_node