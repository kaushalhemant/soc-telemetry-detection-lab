"""Schema regression tests for detection rules in rules/.

These tests guard rule quality: unique IDs, required fields, valid severity
and status, MITRE ATT&CK technique format, and non-empty detection logic.
"""

import re
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

RULES_DIR = ROOT / "rules"
RULE_FILES = sorted(RULES_DIR.glob("*.yml")) + sorted(RULES_DIR.glob("*.yaml"))

REQUIRED_FIELDS = {
    "id",
    "title",
    "description",
    "status",
    "author",
    "date",
    "severity",
    "log_source",
    "detection",
    "tags",
    "remediation",
}
ALLOWED_STATUS = {"experimental", "production"}
ALLOWED_SEVERITY = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
ATTACK_ID_PATTERN = re.compile(r"^T\d{4}(\.\d{3})?$")
DATE_PATTERN = re.compile(r"^\d{4}/\d{2}/\d{2}$")


def _load_rules():
    rules = []
    for path in RULE_FILES:
        rules.append((path, yaml.safe_load(path.read_text(encoding="utf-8"))))
    return rules


def test_rule_files_exist():
    assert len(RULE_FILES) >= 16, "Expected the shipped rule set to be present"


def test_rule_ids_are_unique():
    rules = [rule for _, rule in _load_rules()]
    ids = [rule.get("id") for rule in rules]
    assert len(ids) == len(set(ids)), f"Duplicate rule IDs found: {ids}"


@pytest.mark.parametrize(
    "path,rule",
    _load_rules(),
    ids=[path.name for path, _ in _load_rules()],
)
def test_rule_follows_schema(path, rule):
    assert isinstance(rule, dict), f"{path.name}: rule must be a YAML mapping"

    missing = REQUIRED_FIELDS - set(rule)
    assert not missing, f"{path.name}: missing required fields {sorted(missing)}"

    assert re.match(r"^RULE(-WIN)?-\d{3}$", str(rule["id"])), f"{path.name}: bad rule ID"
    assert len(str(rule["title"]).strip()) >= 8, f"{path.name}: title is too short"
    assert len(str(rule["description"]).strip()) >= 30, f"{path.name}: description is too short"
    assert rule["status"] in ALLOWED_STATUS, f"{path.name}: unknown status {rule['status']}"
    assert str(rule["severity"]).upper() in ALLOWED_SEVERITY, f"{path.name}: bad severity"
    assert DATE_PATTERN.match(str(rule["date"])), f"{path.name}: date must be YYYY/MM/DD"

    log_source = rule["log_source"]
    assert isinstance(log_source, dict) and log_source.get("log_type"), f"{path.name}: missing log_type"

    detection = rule["detection"]
    assert isinstance(detection, dict), f"{path.name}: detection must be a mapping"
    selection = detection.get("selection")
    assert isinstance(selection, dict) and selection, f"{path.name}: selection must not be empty"

    tags = rule["tags"]
    assert isinstance(tags, dict), f"{path.name}: tags must be a mapping"
    assert str(tags.get("mitre_tactic", "")).strip(), f"{path.name}: missing mitre_tactic"
    technique_id = str(tags.get("mitre_technique_id", ""))
    assert ATTACK_ID_PATTERN.match(technique_id), f"{path.name}: bad technique ID {technique_id}"
    assert str(tags.get("mitre_technique_name", "")).strip(), f"{path.name}: missing technique name"

    remediation = rule["remediation"]
    assert isinstance(remediation, list) and remediation, f"{path.name}: remediation must be a non-empty list"


def test_rule_parser_loads_every_rule():
    from engine.rule_parser import load_rules_from_directory

    parsed = load_rules_from_directory(str(RULES_DIR))
    assert len(parsed) == len(RULE_FILES), "Rule parser did not load every rule file"
    for rule in parsed:
        assert rule.id and rule.id != "RULE-UNKNOWN"
        assert rule.mitre_technique_id.startswith("T")
