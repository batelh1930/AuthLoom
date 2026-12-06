from __future__ import annotations

from pathlib import Path
from zoneinfo import ZoneInfo

from authloom.models import EventType
from authloom.parsers.linux_auth import parse_line, parse_log

TZ = ZoneInfo("UTC")
YEAR = 2026


def test_parse_failed_password(fixtures_dir: Path) -> None:
    line = (fixtures_dir / "failed_password.log").read_text(encoding="utf-8").strip()
    event = parse_line(line, YEAR, TZ)
    assert event is not None
    assert event.event_type == EventType.SSH_FAILED_PASSWORD
    assert event.user == "bob"
    assert event.src_ip == "198.51.100.20"
    assert event.src_port == 44321


def test_parse_failed_invalid_user(fixtures_dir: Path) -> None:
    line = (fixtures_dir / "failed_invalid_user.log").read_text(encoding="utf-8").strip()
    event = parse_line(line, YEAR, TZ)
    assert event is not None
    assert event.event_type == EventType.SSH_FAILED_PASSWORD
    assert event.user == "ghost"


def test_parse_invalid_user(fixtures_dir: Path) -> None:
    line = (fixtures_dir / "invalid_user.log").read_text(encoding="utf-8").strip()
    event = parse_line(line, YEAR, TZ)
    assert event is not None
    assert event.event_type == EventType.SSH_INVALID_USER
    assert event.user == "noone"
    assert event.src_ip == "203.0.113.50"


def test_parse_accepted_password(fixtures_dir: Path) -> None:
    line = (fixtures_dir / "accepted_password.log").read_text(encoding="utf-8").strip()
    event = parse_line(line, YEAR, TZ)
    assert event is not None
    assert event.event_type == EventType.SSH_ACCEPTED_PASSWORD
    assert event.user == "alice"


def test_parse_accepted_publickey(fixtures_dir: Path) -> None:
    line = (fixtures_dir / "accepted_publickey.log").read_text(encoding="utf-8").strip()
    event = parse_line(line, YEAR, TZ)
    assert event is not None
    assert event.event_type == EventType.SSH_ACCEPTED_PUBLICKEY
    assert event.user == "deploy"


def test_malformed_lines_are_skipped(fixtures_dir: Path) -> None:
    events, lines_read, lines_skipped = parse_log(
        str(fixtures_dir / "malformed.log"),
        YEAR,
        TZ,
    )
    assert lines_read == 3
    assert lines_skipped == 3
    assert events == []


def test_hostile_long_line_does_not_crash(fixtures_dir: Path) -> None:
    events, lines_read, lines_skipped = parse_log(
        str(fixtures_dir / "hostile_long.log"),
        YEAR,
        TZ,
    )
    assert lines_read == 1
    assert lines_skipped == 0
    assert len(events) == 1
    assert events[0].event_type == EventType.SSH_FAILED_PASSWORD
