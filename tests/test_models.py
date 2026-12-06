from __future__ import annotations

from datetime import datetime, timezone

import pytest

from authloom.models import MAX_SAMPLE_LINES, Alert, Event, EventType, Severity


def test_event_rejects_naive_timestamp() -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        Event(
            timestamp=datetime(2026, 12, 6, 10, 0, 0),
            host="web",
            source="linux_auth",
            event_type=EventType.SSH_FAILED_PASSWORD,
            user="alice",
            src_ip="203.0.113.1",
            src_port=22,
            raw="raw",
        )


def test_event_rejects_invalid_ip() -> None:
    with pytest.raises(ValueError, match="invalid IP"):
        Event(
            timestamp=datetime(2026, 12, 6, 10, 0, 0, tzinfo=timezone.utc),
            host="web",
            source="linux_auth",
            event_type=EventType.SSH_FAILED_PASSWORD,
            user="alice",
            src_ip="not-an-ip",
            src_port=22,
            raw="raw",
        )


def test_event_rejects_invalid_port() -> None:
    with pytest.raises(ValueError, match="invalid port"):
        Event(
            timestamp=datetime(2026, 12, 6, 10, 0, 0, tzinfo=timezone.utc),
            host="web",
            source="linux_auth",
            event_type=EventType.SSH_FAILED_PASSWORD,
            user="alice",
            src_ip="203.0.113.1",
            src_port=70000,
            raw="raw",
        )


def test_alert_caps_sample_lines() -> None:
    lines = tuple(f"line-{index}" for index in range(MAX_SAMPLE_LINES + 3))
    alert = Alert(
        rule_id="SSH-001",
        title="test",
        severity=Severity.MEDIUM,
        mitre=("T1110.001",),
        group="203.0.113.1",
        first_seen=datetime(2026, 12, 6, 10, 0, 0, tzinfo=timezone.utc),
        last_seen=datetime(2026, 12, 6, 10, 1, 0, tzinfo=timezone.utc),
        event_count=8,
        sample_lines=lines,
    )
    assert len(alert.sample_lines) == MAX_SAMPLE_LINES


def test_alert_rejects_naive_timestamps() -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        Alert(
            rule_id="SSH-001",
            title="test",
            severity=Severity.MEDIUM,
            mitre=("T1110.001",),
            group="203.0.113.1",
            first_seen=datetime(2026, 12, 6, 10, 0, 0),
            last_seen=datetime(2026, 12, 6, 10, 1, 0, tzinfo=timezone.utc),
            event_count=1,
            sample_lines=("raw",),
        )
