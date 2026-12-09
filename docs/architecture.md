# Architecture and detection flow

Log Sentinel is a single-file Python CLI with no third-party dependencies or service process.

## Processing stages

1. **Read** the explicitly supplied JSON Lines file one line at a time.
2. **Validate** each object: accepted event name, ISO 8601 timestamp with timezone, IPv4/IPv6 source, and optional string username. Bad rows are skipped with a line-numbered warning.
3. **Normalize** timestamps to UTC and addresses to canonical IP text.
4. **Order** valid events by time so files can contain out-of-order records.
5. **Detect** the densest rolling failure window per address. The default threshold is five failures inside ten minutes; both settings are configurable.
6. **Correlate** a later successful login from that same source and emit a JSON report for analyst review.

## Design choices

- The detector uses a per-source sliding queue. It groups activity into a time window rather than treating a count over an arbitrarily long export as a burst.
- Timestamps without a timezone are rejected instead of guessed.
- The tool produces evidence and context; it does not block an address, label a person malicious, or claim that an account is compromised.
- Complexity is dominated by sorting valid events: `O(n log n)` time and `O(n)` memory.

See [data-format.md](data-format.md) for field definitions and [../THREAT_MODEL.md](../THREAT_MODEL.md) for scope.
