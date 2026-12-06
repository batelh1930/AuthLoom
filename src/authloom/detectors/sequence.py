from __future__ import annotations

from collections import defaultdict, deque
from typing import Any

from authloom.models import MAX_SAMPLE_LINES, Alert, Event
from authloom.rules import Rule, event_types_from_match, parse_window

MAX_EVENTS_PER_GROUP = 1000


def _group_value(event: Event, field_name: str) -> str | None:
    value = getattr(event, field_name, None)
    if value is None:
        return None
    return str(value)


def run_sequence(rule: Rule, events: list[Event]) -> list[Alert]:
    window_seconds = parse_window(rule.window)
    first_match: dict[str, Any] = rule.match["first"]
    then_match: dict[str, Any] = rule.match["then"]
    first_types = event_types_from_match(first_match["event_type"])
    then_types = event_types_from_match(then_match["event_type"])
    needed = int(first_match["count"])

    first_buckets: dict[str, deque[Event]] = defaultdict(deque)
    alerts: list[Alert] = []
    fired: set[str] = set()

    for event in events:
        group = _group_value(event, rule.group_by)
        if group is None:
            continue

        if group in fired:
            continue

        if event.event_type in first_types:
            bucket = first_buckets[group]
            bucket.append(event)
            cutoff = event.timestamp.timestamp() - window_seconds
            while bucket and bucket[0].timestamp.timestamp() < cutoff:
                bucket.popleft()
            while len(bucket) > MAX_EVENTS_PER_GROUP:
                bucket.popleft()
            continue

        if event.event_type not in then_types:
            continue

        bucket = first_buckets[group]
        cutoff = event.timestamp.timestamp() - window_seconds
        while bucket and bucket[0].timestamp.timestamp() < cutoff:
            bucket.popleft()

        if len(bucket) < needed:
            continue

        related = list(bucket) + [event]
        sample = tuple(item.raw for item in related[:MAX_SAMPLE_LINES])
        fired.add(group)
        first_buckets.pop(group, None)
        alerts.append(
            Alert(
                rule_id=rule.id,
                title=rule.title,
                severity=rule.severity,
                mitre=rule.mitre,
                group=group,
                first_seen=related[0].timestamp,
                last_seen=event.timestamp,
                event_count=len(related),
                sample_lines=sample,
            )
        )

    return alerts
