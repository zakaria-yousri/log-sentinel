#!/usr/bin/env python3
"""Detect bursts of failed authentication events in a local JSONL file."""

from __future__ import annotations

import argparse
import ipaddress
import json
import sys
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path


def parse_timestamp(value: object) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("timestamp must be a non-empty ISO 8601 string")
    try:
        timestamp = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("timestamp is not valid ISO 8601") from exc
    if timestamp.tzinfo is None:
        raise ValueError("timestamp must include a timezone")
    return timestamp.astimezone(timezone.utc)


def parse_event(value: object) -> dict:
    if not isinstance(value, dict):
        raise ValueError("event must be a JSON object")
    kind = value.get("event")
    if not isinstance(kind, str) or kind not in {"login_failed", "login_success"}:
        raise ValueError("event must be login_failed or login_success")
    raw_ip = value.get("source_ip")
    if not isinstance(raw_ip, str):
        raise ValueError("source_ip must be a valid IPv4 or IPv6 string")
    try:
        source_ip = str(ipaddress.ip_address(raw_ip))
    except ValueError as exc:
        raise ValueError("source_ip must be a valid IPv4 or IPv6 address") from exc
    user = value.get("user")
    if user is not None and not isinstance(user, str):
        raise ValueError("user must be a string when provided")
    return {
        "timestamp": parse_timestamp(value.get("timestamp")),
        "event": kind,
        "source_ip": source_ip,
        "user": user,
    }


def analyze(path: Path, threshold: int, window_minutes: int) -> dict:
    events: list[dict] = []
    invalid = 0
    with path.open(encoding="utf-8") as stream:
        for line_no, line in enumerate(stream, 1):
            if not line.strip():
                continue
            try:
                events.append(parse_event(json.loads(line)))
            except (json.JSONDecodeError, ValueError) as exc:
                invalid += 1
                print(f"warning: skipped line {line_no}: {exc}", file=sys.stderr)

    events.sort(key=lambda event: event["timestamp"])
    failures: Counter[str] = Counter()
    by_source: dict[str, list[dict]] = defaultdict(list)
    for event in events:
        by_source[event["source_ip"]].append(event)
        if event["event"] == "login_failed":
            failures[event["source_ip"]] += 1

    window = timedelta(minutes=window_minutes)
    alerts = []
    for source_ip, source_events in by_source.items():
        recent_failures: deque[dict] = deque()
        best_window: list[dict] = []
        for event in source_events:
            if event["event"] == "login_failed":
                recent_failures.append(event)
                cutoff = event["timestamp"] - window
                while recent_failures and recent_failures[0]["timestamp"] < cutoff:
                    recent_failures.popleft()
                if len(recent_failures) > len(best_window):
                    best_window = list(recent_failures)
        if len(best_window) >= threshold:
            threshold_reached = best_window[threshold - 1]["timestamp"]
            latest_success = next(
                (
                    event
                    for event in reversed(source_events)
                    if event["event"] == "login_success"
                    and event["timestamp"] > threshold_reached
                ),
                None,
            )
            alerts.append(
                {
                    "source_ip": source_ip,
                    "failures_in_window": len(best_window),
                    "distinct_users": len(
                        {event["user"] for event in best_window if event["user"]}
                    ),
                    "window_start": best_window[0]["timestamp"]
                    .isoformat()
                    .replace("+00:00", "Z"),
                    "window_end": best_window[-1]["timestamp"]
                    .isoformat()
                    .replace("+00:00", "Z"),
                    "threshold_reached_at": threshold_reached.isoformat().replace(
                        "+00:00", "Z"
                    ),
                    "success_after_threshold": latest_success is not None,
                    "success_at": (
                        latest_success["timestamp"].isoformat().replace("+00:00", "Z")
                        if latest_success
                        else None
                    ),
                }
            )

    alerts.sort(key=lambda alert: (-alert["failures_in_window"], alert["source_ip"]))
    return {
        "events_read": len(events),
        "invalid_lines": invalid,
        "failure_threshold": threshold,
        "window_minutes": window_minutes,
        "alerts": alerts,
        "total_failures_by_source": dict(failures.most_common()),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="local JSON Lines event file")
    parser.add_argument(
        "--threshold",
        type=int,
        default=5,
        help="minimum failures in a window (default: 5)",
    )
    parser.add_argument(
        "--window-minutes",
        type=int,
        default=10,
        help="rolling time window (default: 10)",
    )
    parser.add_argument(
        "--output", type=Path, help="write report JSON to this path instead of stdout"
    )
    args = parser.parse_args()
    if args.threshold < 1:
        parser.error("--threshold must be at least 1")
    if args.window_minutes < 1:
        parser.error("--window-minutes must be at least 1")
    try:
        report = analyze(args.input, args.threshold, args.window_minutes)
        rendered = json.dumps(report, indent=2) + "\n"
        if args.output:
            args.output.write_text(rendered, encoding="utf-8")
        else:
            print(rendered, end="")
    except OSError as exc:
        parser.error(str(exc))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
