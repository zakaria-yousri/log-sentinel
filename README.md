# Log Sentinel

![Log Sentinel rolling-window triage preview](overview.svg)

**Documentation:** [Architecture, input format, and report guide](docs/README.md) · [Threat model](THREAT_MODEL.md)

**A lightweight authentication-log triage CLI.** It summarizes local JSON Lines events and flags source addresses with repeated failures. Addresses in the sample are reserved documentation ranges and accounts are fictional.

## What it shows

- Parsing newline-delimited JSON safely, including malformed-row handling.
- Detecting failures inside a configurable rolling time window, rather than across the whole file.
- Summarizing distinct targeted users and the exact threshold time per source.
- Highlighting a later success from the same source for analyst follow-up.
- Writing a machine-readable JSON report for a small analyst workflow.

## Run

Requires Python 3.10+; no third-party packages.

```sh
python analyze.py sample-events.jsonl --threshold 5
python analyze.py sample-events.jsonl --threshold 5 --window-minutes 10 --output report.json
```

Each record must contain an ISO 8601 `timestamp` with a timezone, `event` (`login_failed` or `login_success`), and a valid IPv4 or IPv6 `source_ip`; `user` is optional. Input order does not matter. Malformed lines are skipped with a line-numbered warning. See [sample-report.json](sample-report.json) for the expected report shape.

## Detection logic

Events are sorted by timestamp in UTC. For each source address, the tool keeps a rolling queue of failures and reports the densest window that meets the threshold. If a success occurs later from that source, the report marks it for follow-up. This is not proof that the login was malicious or compromised.

## Safe-use notes

Use synthetic or authorized log exports. The tool reads only the file path you pass and does not contact any network service. Read the [threat model](THREAT_MODEL.md) before adapting it to real logs. See [LICENSE](LICENSE).

