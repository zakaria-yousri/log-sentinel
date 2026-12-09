#!/usr/bin/env python3
"""Summarize authentication events from a local JSON Lines file."""
from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path


def analyze(path: Path, threshold: int) -> dict:
    failures: Counter[str] = Counter()
    successes: Counter[str] = Counter()
    failed_users: dict[str, set[str]] = defaultdict(set)
    events = 0
    invalid = 0
    with path.open(encoding="utf-8") as stream:
        for line_no, line in enumerate(stream, 1):
            if not line.strip():
                continue
            try:
                event = json.loads(line)
                if not isinstance(event, dict):
                    raise ValueError("event must be an object")
                outcome, source = event.get("event"), event.get("source_ip")
                if outcome not in {"login_failed", "login_success"} or not isinstance(source, str):
                    raise ValueError("expected event and source_ip fields")
                events += 1
                if outcome == "login_failed":
                    failures[source] += 1
                    if isinstance(event.get("user"), str):
                        failed_users[source].add(event["user"])
                else:
                    successes[source] += 1
            except (json.JSONDecodeError, ValueError):
                invalid += 1
                print(f"warning: skipped malformed event at line {line_no}")
    return {
        "events_read": events,
        "invalid_lines": invalid,
        "failure_threshold": threshold,
        "sources_over_threshold": [
            {"source_ip": ip, "failures": count, "distinct_users": len(failed_users[ip]),
             "also_had_success": successes[ip] > 0}
            for ip, count in sorted(failures.items(), key=lambda pair: (-pair[1], pair[0]))
            if count >= threshold
        ],
        "failure_counts": dict(failures.most_common()),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="local JSON Lines event file")
    parser.add_argument("--threshold", type=int, default=5, help="minimum failures to flag (default: 5)")
    parser.add_argument("--output", type=Path, help="write report JSON to this path")
    args = parser.parse_args()
    if args.threshold < 1:
        parser.error("--threshold must be at least 1")
    report = analyze(args.input, args.threshold)
    rendered = json.dumps(report, indent=2)
    if args.output:
        args.output.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)


if __name__ == "__main__":
    main()
