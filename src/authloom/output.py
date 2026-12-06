from __future__ import annotations

import json
import re
from collections import Counter

from authloom.models import Alert

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]|\x1b\].*?(?:\x07|\x1b\\)")
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def sanitize(text: str) -> str:
    cleaned = _ANSI_RE.sub("", text)
    cleaned = _CONTROL_RE.sub("", cleaned)
    return cleaned


def format_table(alerts: list[Alert]) -> str:
    if not alerts:
        return "No alerts found."

    headers = ("RULE", "SEVERITY", "GROUP", "COUNT", "FIRST", "LAST", "TITLE")
    rows: list[tuple[str, ...]] = []
    for alert in alerts:
        rows.append(
            (
                sanitize(alert.rule_id),
                sanitize(alert.severity.value),
                sanitize(alert.group),
                str(alert.event_count),
                sanitize(alert.first_seen.isoformat()),
                sanitize(alert.last_seen.isoformat()),
                sanitize(alert.title),
            )
        )

    widths = [len(header) for header in headers]
    for row in rows:
        for index, cell in enumerate(row):
            widths[index] = max(widths[index], len(cell))

    def format_row(values: tuple[str, ...]) -> str:
        return "  ".join(value.ljust(widths[index]) for index, value in enumerate(values))

    lines = [format_row(headers), "  ".join("-" * width for width in widths)]
    lines.extend(format_row(row) for row in rows)
    return "\n".join(lines)


def format_json(alerts: list[Alert]) -> str:
    payload = []
    for alert in alerts:
        item = alert.to_dict()
        item["group"] = sanitize(item["group"])
        item["title"] = sanitize(item["title"])
        item["sample_lines"] = [sanitize(line) for line in item["sample_lines"]]
        payload.append(item)
    return json.dumps(payload, indent=2, ensure_ascii=False)


def format_summary(
    lines_read: int,
    events_parsed: int,
    lines_skipped: int,
    alerts: list[Alert],
) -> str:
    counts = Counter(alert.severity.value for alert in alerts)
    severity_parts = [
        f"{name}={counts.get(name, 0)}" for name in ("critical", "high", "medium", "low")
    ]
    return (
        f"Summary: lines_read={lines_read} events_parsed={events_parsed} "
        f"lines_skipped={lines_skipped} alerts={len(alerts)} "
        f"({', '.join(severity_parts)})"
    )
