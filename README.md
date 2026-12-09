# Log Sentinel 🔎

**A small, offline authentication-log triage tool for learning how detection rules turn events into analyst leads.**

![Log Sentinel overview: authentication events flow into a rolling-window alert report](overview.svg)

[Overview](#overview) · [Detection flow](#detection-flow) · [Project structure](#project-structure) · [Run the demo](#run-the-demo) · [Sample result](#sample-result) · [Safety and limits](#safety-and-limits)

---

## Overview

Log Sentinel reads a local JSON Lines export and highlights source addresses with repeated failed logins inside a configurable rolling time window. It can also flag a later success from the same source so a human reviewer has context for follow-up.

This is a focused learning project, not a SIEM replacement. It does not block addresses, contact a network service, or decide that an account was compromised.

### What this project demonstrates

- Parsing and validating newline-delimited JSON records.
- Requiring timezone-aware timestamps and valid IPv4 or IPv6 addresses.
- Normalizing events to UTC and handling records that arrive out of order.
- Detecting bursts with a per-source sliding window.
- Producing a machine-readable report with evidence and invalid-row counts.

## Detection flow

```mermaid
flowchart LR
  A[Local JSONL events] --> B[Validate fields]
  B --> C[Normalize time and IP]
  C --> D[Sort events]
  D --> E[Rolling failure window]
  E --> F[JSON alert report]
  F --> G[Human review]
```

The default rule is **five failures within ten minutes**. Both values can be changed from the command line. A later successful login is added as context; it is not treated as proof of compromise.

## Project structure

| Path | Purpose |
| --- | --- |
| `analyze.py` | CLI parser, validation, detection, and report generation |
| `sample-events.jsonl` | Fictional event stream using reserved documentation IP ranges |
| `sample-report.json` | Example alert report produced by the workflow |
| `overview.svg` | Project overview graphic |
| `docs/` | Architecture, input format, report guide, and visual preview |
| `THREAT_MODEL.md` | Scope, assumptions, and safe-use notes |

## Run the demo

Requires **Python 3.10 or newer**. There are no third-party dependencies.

```bash
python analyze.py sample-events.jsonl --threshold 5
python analyze.py sample-events.jsonl --threshold 5 --window-minutes 10 --output report.json
```

Input records require `timestamp` (ISO 8601 with timezone), `event` (`login_failed` or `login_success`), and `source_ip`; `user` is optional. Malformed rows are skipped and reported with their line number.

## Sample result

The synthetic sample contains ten valid events. It produces one alert for `192.0.2.44`: five failures across three fictional users in four minutes, followed by a success one minute later. The address belongs to a documentation-only range.

```json
{
  "events_read": 10,
  "invalid_lines": 0,
  "alert": {
    "source_ip": "192.0.2.44",
    "failures_in_window": 5,
    "distinct_users": 3,
    "window_start": "2026-11-01T09:00:00Z",
    "window_end": "2026-11-01T09:04:00Z",
    "success_after_threshold": true,
    "success_at": "2026-11-01T09:05:00Z"
  }
}
```

### Investigation walkthrough

- **Observation:** five failures for three usernames from one source address occur within the configured ten-minute window; a success follows one minute later.
- **Evidence:** the alert records the source, counts, time bounds, and later success. The full synthetic dataset and report can be reproduced with the command above.
- **Inference:** this is a useful credential-abuse lead and merits checking the corresponding account and source in authorized logs.
- **Limit:** the event stream cannot identify a person, prove intent, or establish account compromise. The sample IP is reserved for documentation and is not a live attacker.

![Illustrative sample alert report](docs/report-preview.svg)

For field definitions, see [Input and report formats](docs/data-format.md). The expected JSON is in [sample-report.json](sample-report.json).

## Documentation

- [Documentation index](docs/README.md)
- [Architecture and detection behavior](docs/architecture.md)
- [Input and report formats](docs/data-format.md)
- [Threat model](THREAT_MODEL.md)

## Safety and limits

Use synthetic data or log exports you are authorized to analyze. The program reads only the path supplied to it and performs no network activity. Real authentication logs and reports can contain sensitive information. A threshold alert is a review lead, not a verdict.

## License

[MIT](LICENSE)
