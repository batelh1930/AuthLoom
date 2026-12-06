from __future__ import annotations

from authloom.output import sanitize


def test_sanitize_strips_ansi_and_controls() -> None:
    dirty = "user\x1b[31mEvil\x1b[0m\x07name"
    assert sanitize(dirty) == "userEvilname"
