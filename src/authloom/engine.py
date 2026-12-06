from __future__ import annotations

from authloom.detectors.sequence import run_sequence
from authloom.detectors.threshold import run_threshold
from authloom.models import Alert, Event
from authloom.rules import Rule


def run_engine(events: list[Event], rules: list[Rule]) -> list[Alert]:
    alerts: list[Alert] = []
    for rule in rules:
        if rule.type == "threshold":
            alerts.extend(run_threshold(rule, events))
        elif rule.type == "sequence":
            alerts.extend(run_sequence(rule, events))
    alerts.sort(key=lambda alert: (alert.severity.value, alert.rule_id, alert.group))
    return alerts
