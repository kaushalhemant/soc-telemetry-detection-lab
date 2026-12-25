# Security Policy

## Supported versions

Security fixes are applied to the `main` branch only.

| Branch | Supported |
| --- | --- |
| `main` | Yes |
| Older commits and forks | No |

## Reporting a vulnerability

Do not open a public GitHub issue for a security problem.

Use one of these private channels:

1. GitHub private vulnerability report: go to the **Security** tab of this repository and click **Report a vulnerability**.
2. Email: hemuh877@gmail.com

Please include:

- A short description of the problem and the affected file or endpoint.
- Steps to reproduce it, or a small proof of concept.
- The impact you expect.

I aim to reply within 5 business days. I will confirm the report, agree on a fix plan, and credit you in the fix note unless you ask to stay anonymous.

## Scope

In scope:

- The FastAPI backend and REST endpoints in `api/` and `bridge.py`.
- The rule parser, detection engine, metrics engine, exporters, and importers in `engine/`.
- The endpoint collectors in `agent/`.
- The dashboard in `web/`.

Out of scope by design:

- The attack simulator (`generator/`) creates synthetic attack events on purpose. This is lab data, not a vulnerability.
- The lab has no user login. It is made for a local machine or a private network. Do not expose it to the internet without an authenticating reverse proxy.
- Findings produced by detection rules are test scenarios, not statements about real hosts.

## Security model and data handling

- The Burp Suite XML importer disables entity resolution (XXE-safe) and limits upload size to 2 MB.
- API request bodies have size limits. Triage notes are limited to 2000 characters.
- Live telemetry is stored in memory per server process. Live events have no ground-truth label, so they do not change benchmark metrics.
- Do not send real secrets or personal data in simulated events, triage notes, or imported logs.
- API keys and environment values belong in a local `.env` file, never in commits.
