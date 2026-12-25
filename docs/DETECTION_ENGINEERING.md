# Detection Engineering Standards

This document explains how rules, tests, and metrics work in this lab. It also states the limits of the engine, so results are not over-claimed.

## Rule format

Rules live in `rules/` as YAML files. The format follows the SIGMA rule layout and adds fields for the lab's in-memory engine.

| Field | Required | Meaning |
| --- | --- | --- |
| `id` | Yes | Unique rule ID. `RULE-NNN` for Linux and generic rules, `RULE-WIN-NNN` for Windows Sysmon rules. |
| `title` | Yes | Short name of the detection. |
| `description` | Yes | What the rule looks for and why it matters. |
| `status` | Yes | Lifecycle state: `experimental` or `production`. |
| `author` | Yes | Rule author. |
| `date` | Yes | Last change date, format `YYYY/MM/DD`. |
| `severity` | Yes | One of `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`. |
| `log_source.log_type` | Yes | Expected telemetry type, for example `auth.log`, `auditd.log`, `windows.sysmon`, `syslog`. |
| `detection.selection` | Yes | Field/value pairs that must all match a single event. |
| `detection.condition` | No | Extra field checks with operators. |
| `detection.time_window_seconds` | No | Window for grouped events (default 60). |
| `detection.threshold` | No | `count` and `group_by` for multi-event rules. |
| `tags` | Yes | `mitre_tactic`, `mitre_technique_id`, `mitre_technique_name`. |
| `remediation` | Yes | List of response steps. |

### Supported operators

`equals`, `not_equals`, `in`, `not_in`, `greater_than`, `contains`, `contains_any`, `startswith`, `endswith`, `regex` (case-insensitive search).

### Difference from full SIGMA

This lab implements a deterministic subset of SIGMA. It does not parse full SigmaHQ rules that use field modifiers such as `|contains`, `|base64offset`, or `|all`. Rules here use a `selection` block plus the operators above. Treat the files as "SIGMA-style", not as drop-in SigmaHQ rules.

## MITRE ATT&CK mapping

Every rule has one technique ID (for example `T1110.001`) and a tactic name. The schema test checks the ID format (`T` plus four digits, optional sub-technique). The Navigator layer export builds its coverage matrix from these tags. Mapping shows coverage of this lab only, not coverage of a real environment.

## Test scenarios

Rules are validated with three layers of checks:

1. **True-positive tests:** `tests/test_engine.py` sends attack events for each simulated scenario and asserts that the expected rule fires.
2. **False-positive tests:** the benign baseline generator sends normal traffic and the suite asserts that no rule fires.
3. **Schema regression tests:** `tests/test_rules_schema.py` checks every rule file for required fields, unique IDs, valid severity and status, ATT&CK ID format, and non-empty selection and remediation.
4. **Scenario validation suite:** 13 deterministic scenarios run through `engine/detection_validator.py`. Each scenario has a documented expected outcome. Results are shown in the dashboard and are not edited by hand.

When you add a rule, add at least one true-positive and one false-positive test.

## Metrics: definitions and honesty rules

Metrics are computed only from events that carry a ground-truth label (attack or benign).

- **Precision** = TP / (TP + FP). Shown as N/A when there are no predicted positives.
- **Recall** = TP / (TP + FN). Shown as N/A when there are no actual attacks.
- **False positive rate** = FP / (FP + TN). Shown as N/A when there are no benign events.
- **MTTD** = average time between the first event of a scenario and the matching alert.

Live telemetry from collectors has no label, so it never changes these numbers. The lab does not claim real-world detection rates. Numbers in the dashboard come from the built-in scenarios and the benign baseline only.

## Rule lifecycle and version history

- `experimental`: rule logic is new. It has a passing scenario test but limited tuning.
- `production`: rule logic is reviewed, has true-positive and false-positive tests, and passed the full suite.

Every rule change must add an entry to `rules/CHANGELOG.md` with date, rule ID, and what changed. The rule's `date` field must be updated in the same change.

## Known limits

- Rules match structured fields of normalized events, not raw log text from arbitrary products.
- Field names must match the lab's event model (`generator/models.py`) or the details dictionary of a log event.
- The engine holds state in memory. Restarting the server clears correlation windows.
- This is a lab and portfolio project, not a production SIEM. Do not treat its results as a security assessment of any real host.
