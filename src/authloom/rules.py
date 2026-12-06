from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from authloom.models import EventType, Severity


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: Severity
    mitre: tuple[str, ...]
    type: str
    match: dict[str, Any]
    group_by: str
    window: str
    threshold: int | None = None
    distinct: str | None = None


def parse_window(window: str) -> int:
    text = window.strip().lower()
    if text.endswith("m"):
        return int(text[:-1]) * 60
    if text.endswith("h"):
        return int(text[:-1]) * 3600
    if text.endswith("s"):
        return int(text[:-1])
    raise ValueError(f"invalid window format: {window}")


def _require(data: dict[str, Any], key: str, rule_path: Path) -> Any:
    if key not in data:
        raise ValueError(f"invalid rule {rule_path}: missing field '{key}'")
    return data[key]


def _normalize_event_types(value: Any, rule_path: Path) -> tuple[EventType, ...]:
    if isinstance(value, str):
        values = [value]
    elif isinstance(value, list):
        values = value
    else:
        raise ValueError(f"invalid rule {rule_path}: match.event_type must be str or list")
    result: list[EventType] = []
    for item in values:
        try:
            result.append(EventType(item))
        except ValueError as exc:
            raise ValueError(
                f"invalid rule {rule_path}: unknown event_type '{item}'"
            ) from exc
    return tuple(result)


def load_rule(path: Path) -> Rule:
    try:
        with open(path, encoding="utf-8") as handle:
            data = yaml.safe_load(handle)
    except yaml.YAMLError as exc:
        raise ValueError(f"invalid rule {path}: YAML error: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"invalid rule {path}: root must be a mapping")

    rule_id = str(_require(data, "id", path))
    title = str(_require(data, "title", path))
    try:
        severity = Severity(str(_require(data, "severity", path)))
    except ValueError as exc:
        raise ValueError(f"invalid rule {path}: bad severity") from exc

    mitre_raw = _require(data, "mitre", path)
    if not isinstance(mitre_raw, list) or not mitre_raw:
        raise ValueError(f"invalid rule {path}: mitre must be a non-empty list")
    mitre = tuple(str(item) for item in mitre_raw)

    rule_type = str(_require(data, "type", path))
    if rule_type not in {"threshold", "sequence"}:
        raise ValueError(f"invalid rule {path}: type must be threshold or sequence")

    match = _require(data, "match", path)
    if not isinstance(match, dict):
        raise ValueError(f"invalid rule {path}: match must be a mapping")

    group_by = str(_require(data, "group_by", path))
    window = str(_require(data, "window", path))
    try:
        parse_window(window)
    except ValueError as exc:
        raise ValueError(f"invalid rule {path}: {exc}") from exc

    threshold: int | None = None
    distinct: str | None = None

    if rule_type == "threshold":
        if "event_type" not in match:
            raise ValueError(f"invalid rule {path}: match.event_type is required")
        _normalize_event_types(match["event_type"], path)
        if "threshold" not in data:
            raise ValueError(f"invalid rule {path}: missing field 'threshold'")
        threshold = int(data["threshold"])
        if threshold < 1:
            raise ValueError(f"invalid rule {path}: threshold must be >= 1")
        if "distinct" in data and data["distinct"] is not None:
            distinct = str(data["distinct"])
    else:
        if "first" not in match or "then" not in match:
            raise ValueError(f"invalid rule {path}: sequence needs match.first and match.then")
        first = match["first"]
        then = match["then"]
        if not isinstance(first, dict) or not isinstance(then, dict):
            raise ValueError(f"invalid rule {path}: match.first/then must be mappings")
        if "event_type" not in first or "count" not in first:
            raise ValueError(f"invalid rule {path}: match.first needs event_type and count")
        if "event_type" not in then:
            raise ValueError(f"invalid rule {path}: match.then needs event_type")
        _normalize_event_types(first["event_type"], path)
        _normalize_event_types(then["event_type"], path)
        if int(first["count"]) < 1:
            raise ValueError(f"invalid rule {path}: match.first.count must be >= 1")

    return Rule(
        id=rule_id,
        title=title,
        severity=severity,
        mitre=mitre,
        type=rule_type,
        match=match,
        group_by=group_by,
        window=window,
        threshold=threshold,
        distinct=distinct,
    )


def load_rules(rules_dir: str | Path) -> list[Rule]:
    directory = Path(rules_dir)
    if not directory.is_dir():
        raise ValueError(f"rules directory not found: {directory}")
    paths = sorted(directory.glob("*.yml")) + sorted(directory.glob("*.yaml"))
    if not paths:
        raise ValueError(f"no rule files found in {directory}")
    return [load_rule(path) for path in paths]


def event_types_from_match(match_value: Any) -> set[EventType]:
    if isinstance(match_value, str):
        return {EventType(match_value)}
    return {EventType(item) for item in match_value}
