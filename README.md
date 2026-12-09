# Log Sentinel

![Log Sentinel event triage preview](overview.svg)

**A lightweight authentication-log triage CLI.** It summarizes local JSON Lines events and flags source addresses with repeated failures. Addresses in the sample are reserved documentation ranges and accounts are fictional.

## What it shows

- Parsing newline-delimited JSON safely, including malformed-row handling.
- Summarizing repeated failures and distinct targeted users per source.
- Reporting whether a source also had a successful login for follow-up.
- Writing a machine-readable JSON report for a small analyst workflow.

## Run

Requires Python 3.10+; no third-party packages.

```sh
python analyze.py sample-events.jsonl --threshold 5
python analyze.py sample-events.jsonl --output report.json
```

Input records should contain `event` (`login_failed` or `login_success`) and `source_ip`; optional `user` is used only for distinct-user counts. Malformed lines are skipped with a warning. This is a triage aid, not a detection engine: it does not correlate time windows or establish malicious intent.

## Safe-use notes

Use synthetic or authorized log exports. The tool reads only the file path you pass and does not contact any network service. See [LICENSE](LICENSE).
