from __future__ import annotations

import re
from datetime import datetime
from zoneinfo import ZoneInfo

from authloom.models import Event, EventType

_MONTHS = {
    "Jan": 1,
    "Feb": 2,
    "Mar": 3,
    "Apr": 4,
    "May": 5,
    "Jun": 6,
    "Jul": 7,
    "Aug": 8,
    "Sep": 9,
    "Oct": 10,
    "Nov": 11,
    "Dec": 12,
}

_PREFIX = (
    r"^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+sshd\[\d+\]:\s+"
)

_FAILED_INVALID = re.compile(
    _PREFIX
    + r"Failed password for invalid user (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
_FAILED = re.compile(
    _PREFIX + r"Failed password for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
_INVALID_USER = re.compile(
    _PREFIX + r"Invalid user (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
_ACCEPTED_PASSWORD = re.compile(
    _PREFIX + r"Accepted password for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
_ACCEPTED_PUBLICKEY = re.compile(
    _PREFIX + r"Accepted publickey for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)

_PATTERNS: list[tuple[re.Pattern[str], EventType]] = [
    (_FAILED_INVALID, EventType.SSH_FAILED_PASSWORD),
    (_FAILED, EventType.SSH_FAILED_PASSWORD),
    (_INVALID_USER, EventType.SSH_INVALID_USER),
    (_ACCEPTED_PASSWORD, EventType.SSH_ACCEPTED_PASSWORD),
    (_ACCEPTED_PUBLICKEY, EventType.SSH_ACCEPTED_PUBLICKEY),
]


def _build_timestamp(
    month: str,
    day: str,
    time_str: str,
    year: int,
    tz: ZoneInfo,
) -> datetime | None:
    month_num = _MONTHS.get(month)
    if month_num is None:
        return None
    hour, minute, second = (int(part) for part in time_str.split(":"))
    try:
        return datetime(year, month_num, int(day), hour, minute, second, tzinfo=tz)
    except ValueError:
        return None


def parse_line(line: str, year: int, tz: ZoneInfo) -> Event | None:
    text = line.rstrip("\n")
    for pattern, event_type in _PATTERNS:
        match = pattern.match(text)
        if match is None:
            continue
        groups = match.groupdict()
        timestamp = _build_timestamp(
            groups["month"],
            groups["day"],
            groups["time"],
            year,
            tz,
        )
        if timestamp is None:
            return None
        try:
            return Event(
                timestamp=timestamp,
                host=groups["host"],
                source="linux_auth",
                event_type=event_type,
                user=groups["user"],
                src_ip=groups["ip"],
                src_port=int(groups["port"]),
                raw=text,
            )
        except ValueError:
            return None
    return None


def parse_log(
    path: str,
    year: int,
    tz: ZoneInfo,
) -> tuple[list[Event], int, int]:
    events: list[Event] = []
    lines_read = 0
    lines_skipped = 0
    with open(path, encoding="utf-8", errors="replace") as handle:
        for line in handle:
            lines_read += 1
            event = parse_line(line, year, tz)
            if event is None:
                lines_skipped += 1
                continue
            events.append(event)
    return events, lines_read, lines_skipped
