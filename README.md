# AuthLoom

AuthLoom is a detection engine and research lab for Linux SSH authentication logs. It turns raw `auth.log` lines into structured events, runs YAML detection rules as code, and prints alerts mapped to MITRE ATT&CK techniques.

## Install

Requires Python 3.12+.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Run

```bash
authloom scan --log samples/auth.log --rules rules/ --format table --year 2026 --tz UTC
authloom scan --log samples/auth.log --format json --year 2026
```

Exit codes:

| Code | Meaning |
| --- | --- |
| `0` | No alerts |
| `1` | Alerts found |
| `2` | Error (missing file, invalid rule, bad timezone, ...) |

## Example output

```text
RULE     SEVERITY  GROUP          COUNT  FIRST                      LAST                       TITLE
-------  --------  -------------  -----  -------------------------  -------------------------  --------------------------------------
SSH-002  high      203.0.113.77   11     2026-12-06T10:20:10+00:00  2026-12-06T10:22:45+00:00  Successful login after brute force
SSH-004  high      198.51.100.99  1      2026-12-06T10:35:22+00:00  2026-12-06T10:35:22+00:00  Direct root login over SSH
SSH-001  medium    203.0.113.77   10     2026-12-06T10:20:10+00:00  2026-12-06T10:22:18+00:00  SSH brute force from a single source
SSH-003  medium    203.0.113.77   5      2026-12-06T10:20:10+00:00  2026-12-06T10:21:33+00:00  Password spraying from a single source
Summary: lines_read=33 events_parsed=24 lines_skipped=9 alerts=4 (critical=0, high=2, medium=2, low=0)
```

## Built-in rules

| ID | Detects | Severity | ATT&CK |
| --- | --- | --- | --- |
| SSH-001 | Brute force: ≥10 failed passwords from one IP in 5 minutes | medium | T1110.001 |
| SSH-002 | ≥5 failures then a successful login from the same IP in 10 minutes | high | T1110, T1078 |
| SSH-003 | Password spraying: ≥5 distinct usernames failing from one IP in 10 minutes | medium | T1110.003 |
| SSH-004 | Any successful SSH login as `root` | high | T1078.003 |

## How to write a rule

Add a YAML file under `rules/`. Two types are supported:

**Threshold** — count matching events (optionally distinct values) in a time window:

```yaml
id: SSH-001
title: SSH brute force from a single source
severity: medium
mitre:
  - T1110.001
type: threshold
match:
  event_type: ssh_failed_password
group_by: src_ip
threshold: 10
window: 5m
```

**Sequence** — event A happens N times, then event B, from the same group:

```yaml
id: SSH-002
title: Successful login after brute force
severity: high
mitre:
  - T1110
  - T1078
type: sequence
match:
  first:
    event_type: ssh_failed_password
    count: 5
  then:
    event_type:
      - ssh_accepted_password
      - ssh_accepted_publickey
group_by: src_ip
window: 10m
```

Load rules only through AuthLoom (`yaml.safe_load`). Invalid rules fail the scan with exit code `2`.

## Architecture

```text
auth.log
   |
   v
parsers/linux_auth.py  -->  Event list
   |
   v
rules/*.yml  -->  rules.py  -->  Rule list
   |
   v
engine.py
   |-- detectors/threshold.py
   |-- detectors/sequence.py
   |
   v
Alert list  -->  output.py (table / JSON)  -->  CLI summary + exit code
```

## Tests and CI

```bash
ruff check .
pytest -q
```

GitHub Actions runs ruff and pytest on Python 3.12 and 3.14 for every push and pull request.

## Performance note

On a development laptop, scanning 100,000 lines from a repeated sample finished in about **1.5 seconds** (`authloom scan --format json`).

## Known limitations

- Only Linux SSH `auth.log` / syslog-style lines are supported.
- Syslog lines have no year or timezone; pass `--year` and `--tz`.
- No live follow mode, database, UI, or multi-source correlation yet.
- One alert per rule/group once a threshold or sequence is met.
- Sample lines stored on each alert are capped.

## License

MIT — Copyright (c) 2026 Batel Harush
