# Input and report formats

## JSON Lines input

One JSON object per line. `timestamp`, `event`, and `source_ip` are required. `user` is optional.

```json
{"timestamp":"2026-11-01T09:00:00Z","event":"login_failed","user":"demo-alex","source_ip":"192.0.2.44"}
```

Accepted events are `login_failed` and `login_success`. Timestamps must include a timezone. IP addresses are parsed and normalized with Python's `ipaddress` module. Empty lines are ignored; invalid records are counted and reported to stderr.

## JSON report

The top-level report contains valid event and invalid line counts, the threshold and window, alerts, and total failures by source. Each alert includes its selected window boundaries, distinct users, threshold time, and whether a later success was observed from that address.

The exact synthetic example is available in [sample-report.json](../sample-report.json). The report contains only information already present in the input; treat real reports as potentially sensitive log data.
