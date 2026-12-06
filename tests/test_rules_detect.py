from __future__ import annotations

from pathlib import Path
from zoneinfo import ZoneInfo

from authloom.engine import run_engine
from authloom.parsers.linux_auth import parse_log
from authloom.rules import load_rules

TZ = ZoneInfo("UTC")
YEAR = 2026


def _alerts_for(fixtures_dir: Path, rules_dir: Path, name: str) -> list[str]:
    events, _, _ = parse_log(str(fixtures_dir / name), YEAR, TZ)
    rules = load_rules(rules_dir)
    return [alert.rule_id for alert in run_engine(events, rules)]


def test_ssh001_positive(fixtures_dir: Path, rules_dir: Path) -> None:
    assert "SSH-001" in _alerts_for(fixtures_dir, rules_dir, "ssh001_positive.log")


def test_ssh001_negative(fixtures_dir: Path, rules_dir: Path) -> None:
    assert "SSH-001" not in _alerts_for(fixtures_dir, rules_dir, "ssh001_negative.log")


def test_ssh002_positive(fixtures_dir: Path, rules_dir: Path) -> None:
    assert "SSH-002" in _alerts_for(fixtures_dir, rules_dir, "ssh002_positive.log")


def test_ssh002_negative(fixtures_dir: Path, rules_dir: Path) -> None:
    assert "SSH-002" not in _alerts_for(fixtures_dir, rules_dir, "ssh002_negative.log")


def test_ssh003_positive(fixtures_dir: Path, rules_dir: Path) -> None:
    assert "SSH-003" in _alerts_for(fixtures_dir, rules_dir, "ssh003_positive.log")


def test_ssh003_negative(fixtures_dir: Path, rules_dir: Path) -> None:
    assert "SSH-003" not in _alerts_for(fixtures_dir, rules_dir, "ssh003_negative.log")


def test_ssh004_positive(fixtures_dir: Path, rules_dir: Path) -> None:
    assert "SSH-004" in _alerts_for(fixtures_dir, rules_dir, "ssh004_positive.log")


def test_ssh004_negative(fixtures_dir: Path, rules_dir: Path) -> None:
    assert "SSH-004" not in _alerts_for(fixtures_dir, rules_dir, "ssh004_negative.log")
