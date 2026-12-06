from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from authloom.models import Event, EventType

FIXTURES = Path(__file__).parent / "fixtures"
ROOT = Path(__file__).resolve().parents[1]
RULES_DIR = ROOT / "rules"


@pytest.fixture
def fixtures_dir() -> Path:
    return FIXTURES


@pytest.fixture
def rules_dir() -> Path:
    return RULES_DIR


def make_event(
    event_type: EventType,
    *,
    minute: int = 0,
    second: int = 0,
    user: str | None = "alice",
    src_ip: str | None = "203.0.113.10",
    src_port: int | None = 40000,
    host: str = "webserver",
    raw: str | None = None,
) -> Event:
    timestamp = datetime(2026, 12, 6, 10, minute, second, tzinfo=timezone.utc)
    line = raw or (
        f"Dec  6 10:{minute:02d}:{second:02d} {host} sshd[1000]: "
        f"{event_type.value} user={user} from {src_ip} port {src_port}"
    )
    return Event(
        timestamp=timestamp,
        host=host,
        source="linux_auth",
        event_type=event_type,
        user=user,
        src_ip=src_ip,
        src_port=src_port,
        raw=line,
    )
