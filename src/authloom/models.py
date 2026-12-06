from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from ipaddress import ip_address
from typing import Any


class EventType(str, Enum):
    SSH_FAILED_PASSWORD = "ssh_failed_password"
    SSH_INVALID_USER = "ssh_invalid_user"
    SSH_ACCEPTED_PASSWORD = "ssh_accepted_password"
    SSH_ACCEPTED_PUBLICKEY = "ssh_accepted_publickey"


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


MAX_SAMPLE_LINES = 5


def _validate_ip(value: str | None) -> str | None:
    if value is None:
        return None
    try:
        ip_address(value)
    except ValueError as exc:
        raise ValueError(f"invalid IP address: {value}") from exc
    return value


def _validate_port(value: int | None) -> int | None:
    if value is None:
        return None
    if not isinstance(value, int) or value < 0 or value > 65535:
        raise ValueError(f"invalid port: {value}")
    return value


@dataclass(frozen=True)
class Event:
    timestamp: datetime
    host: str
    source: str
    event_type: EventType
    user: str | None
    src_ip: str | None
    src_port: int | None
    raw: str

    def __post_init__(self) -> None:
        if self.timestamp.tzinfo is None:
            raise ValueError("timestamp must be timezone-aware")
        object.__setattr__(self, "src_ip", _validate_ip(self.src_ip))
        object.__setattr__(self, "src_port", _validate_port(self.src_port))


@dataclass(frozen=True)
class Alert:
    rule_id: str
    title: str
    severity: Severity
    mitre: tuple[str, ...]
    group: str
    first_seen: datetime
    last_seen: datetime
    event_count: int
    sample_lines: tuple[str, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        if self.first_seen.tzinfo is None or self.last_seen.tzinfo is None:
            raise ValueError("alert timestamps must be timezone-aware")
        if len(self.sample_lines) > MAX_SAMPLE_LINES:
            object.__setattr__(self, "sample_lines", tuple(self.sample_lines[:MAX_SAMPLE_LINES]))

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.value,
            "mitre": list(self.mitre),
            "group": self.group,
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "event_count": self.event_count,
            "sample_lines": list(self.sample_lines),
        }
