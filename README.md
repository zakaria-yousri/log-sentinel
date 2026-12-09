# Log Sentinel

![How events become a report](overview.svg)

This command-line tool reads authentication events from a JSONL file. It looks for repeated failed logins from one address during a time window and prints an alert for review.

## Run

Requires Python 3.10 or newer. No extra packages are needed.

~~~powershell
python analyze.py sample-events.jsonl --threshold 5
python analyze.py sample-events.jsonl --threshold 5 --window-minutes 10 --output report.json
~~~

Each event needs a timestamp, event type, and source IP. The user field is optional. Bad lines are reported and skipped.

## Example

The sample has ten valid events. It finds five failures from 192.0.2.44 in four minutes, followed by a successful login.

![Example alert report](docs/report-preview.svg)

![Detection steps](docs/architecture.svg)

## Limits

The sample uses fictional addresses. An alert is a lead for an analyst; it does not prove a login was malicious.

More details: [data format](docs/data-format.md), [threat model](THREAT_MODEL.md).

## License

MIT.