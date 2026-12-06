from __future__ import annotations

from pathlib import Path

from authloom.cli import scan

ROOT = Path(__file__).resolve().parents[1]


def test_cli_exit_alerts_found() -> None:
    code = scan(
        log_path=str(ROOT / "samples" / "auth.log"),
        rules_dir=str(ROOT / "rules"),
        output_format="table",
        year=2026,
        tz_name="UTC",
    )
    assert code == 1


def test_cli_exit_no_alerts(tmp_path: Path) -> None:
    log_path = tmp_path / "clean.log"
    log_path.write_text(
        "Dec  6 10:05:41 webserver sshd[2210]: Accepted password for alice "
        "from 192.0.2.10 port 51234 ssh2\n",
        encoding="utf-8",
    )
    code = scan(
        log_path=str(log_path),
        rules_dir=str(ROOT / "rules"),
        output_format="json",
        year=2026,
        tz_name="UTC",
    )
    assert code == 0


def test_cli_exit_missing_file(tmp_path: Path) -> None:
    code = scan(
        log_path=str(tmp_path / "missing.log"),
        rules_dir=str(ROOT / "rules"),
        output_format="table",
        year=2026,
        tz_name="UTC",
    )
    assert code == 2


def test_cli_exit_invalid_rules(tmp_path: Path) -> None:
    log_path = tmp_path / "one.log"
    log_path.write_text(
        "Dec  6 10:05:41 webserver sshd[2210]: Accepted password for alice "
        "from 192.0.2.10 port 51234 ssh2\n",
        encoding="utf-8",
    )
    bad_rules = tmp_path / "bad_rules"
    bad_rules.mkdir()
    (bad_rules / "bad.yml").write_text("id: BAD\n", encoding="utf-8")
    code = scan(
        log_path=str(log_path),
        rules_dir=str(bad_rules),
        output_format="table",
        year=2026,
        tz_name="UTC",
    )
    assert code == 2
