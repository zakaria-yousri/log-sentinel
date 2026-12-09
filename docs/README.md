# Log Sentinel documentation

Log Sentinel is a dependency-free Python CLI for reviewing authentication events from a local JSON Lines file. It detects bursts of failed logins in a rolling time window and records useful context for a human analyst.

## Quick start

```sh
python analyze.py sample-events.jsonl --threshold 5 --window-minutes 10 --output report.json
```

Python 3.10+ is required. No network connection or third-party package is used.

## Processing and detection

1. Read the explicitly supplied file one record at a time.
2. Validate event name, timezone-aware ISO 8601 timestamp, IP address, and optional username. Invalid records are skipped with line-numbered warnings.
3. Normalize addresses and timestamps, then sort valid records chronologically.
4. For each source, evaluate a sliding window of failures. Defaults are five failures within ten minutes; both are configurable.
5. Include distinct usernames, threshold time, and whether a later successful login came from that source.

The sorting stage is O(n log n) time and the report is O(n) memory. Timestamps without timezone information are rejected instead of guessed.

## Input format

One JSON object per line. Required fields: `timestamp`, `event` (`login_failed` or `login_success`), and `source_ip`. Optional field: `user`. See [sample events](../sample-events.jsonl).

```json
{"timestamp":"2026-11-01T09:00:00Z","event":"login_failed","user":"demo-alex","source_ip":"192.0.2.44"}
```

## Reading the report

The JSON report includes counts for valid and invalid rows, detection settings, alerts, and failure totals by source. An alert is a signal for review, not proof of malicious activity or account compromise. See [sample report](../sample-report.json).

## Scope and safety

Only the path explicitly supplied to the CLI is read. The tool does not contact services or block addresses. Use synthetic data or logs you are authorized to analyze. Reports can contain sensitive account and network details; handle real data accordingly. See [threat model](../THREAT_MODEL.md).
