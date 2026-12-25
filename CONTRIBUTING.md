# Contributing

Thanks for your interest in the SOC Telemetry Detection Lab.

## Development setup

```bash
git clone https://github.com/kaushalhemant/soc-telemetry-detection-lab.git
cd soc-telemetry-detection-lab
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt ruff
```

## Checks before you open a pull request

```bash
ruff check .
pytest -q
```

Both checks also run in CI (`.github/workflows/ci.yml`) on Python 3.10 and 3.12.

## Adding or changing a detection rule

1. Copy an existing rule in `rules/` and keep the same field names. The parser reads `id`, `title`, `description`, `status`, `author`, `date`, `severity`, `log_source`, `detection`, `tags`, and `remediation`.
2. Use a unique rule ID. Linux and generic rules use `RULE-NNN`; Windows Sysmon rules use `RULE-WIN-NNN`.
3. Map the rule to one MITRE ATT&CK technique ID (for example `T1110.001`) and name the tactic.
4. Add at least one true-positive test and one false-positive test in `tests/`.
5. Add a line to `rules/CHANGELOG.md`.
6. Run `pytest -q tests/test_rules_schema.py` to confirm the rule passes the schema checks.

The rule schema and engine limits are described in `docs/DETECTION_ENGINEERING.md`.

## Pull request checklist

- [ ] Tests pass locally (`pytest -q`).
- [ ] `ruff check .` reports no errors.
- [ ] New or changed behavior has a test.
- [ ] Documentation is updated when behavior changes.
- [ ] No secrets, real user data, or private scan reports are committed.
- [ ] Commits use clear messages, for example `feat(engine): add rule for ...`.

## Reporting security issues

Follow `SECURITY.md` and report privately. Do not open a public issue.
