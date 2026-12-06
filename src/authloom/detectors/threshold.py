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


def _matches_filters(event: Event, match: dict[str, Any]) -> bool:
    event_types = event_types_from_match(match["event_type"])
    if event.event_type not in event_types:
        return False
    if "user" in match and match["user"] is not None:
        if event.user != match["user"]:
            return False
    return True


def run_threshold(rule: Rule, events: list[Event]) -> list[Alert]:
    if rule.threshold is None:
        return []

    window_seconds = parse_window(rule.window)
    buckets: dict[str, deque[Event]] = defaultdict(deque)
    alerts: list[Alert] = []
    fired: set[str] = set()

    for event in events:
        if not _matches_filters(event, rule.match):
            continue
        group = _group_value(event, rule.group_by)
        if group is None:
            continue

        if group in fired:
            continue

        bucket = buckets[group]
        bucket.append(event)
        cutoff = event.timestamp.timestamp() - window_seconds
        while bucket and bucket[0].timestamp.timestamp() < cutoff:
            bucket.popleft()
        while len(bucket) > MAX_EVENTS_PER_GROUP:
            bucket.popleft()

        if rule.distinct:
            values = {
                getattr(item, rule.distinct)
                for item in bucket
                if getattr(item, rule.distinct, None) is not None
            }
            count = len(values)
        else:
            count = len(bucket)

        if count < rule.threshold:
            continue

        fired.add(group)
        sample = tuple(item.raw for item in list(bucket)[:MAX_SAMPLE_LINES])
        alerts.append(
            Alert(
                rule_id=rule.id,
                title=rule.title,
                severity=rule.severity,
                mitre=rule.mitre,
                group=group,
                first_seen=bucket[0].timestamp,
                last_seen=bucket[-1].timestamp,
                event_count=count,
                sample_lines=sample,
            )
        )
        buckets.pop(group, None)

    return alerts
