# PRD — AuthLoom

**Product Requirements Document · v0.1 draft · 2026-12-06**
**Owner:** Batel · **Mentor review:** Claude

> A PRD describes *what* we are building and *why*, and how we will know it works.
> It is the single source of truth for the AI coding assistant (Cursor / Claude Code).
> Implementation details belong in code and tests, not here.

---

## 1. Summary

AuthLoom is a detection engine and research lab for security logs. It reads raw logs, turns them into structured events, runs **detection rules written as code**, and produces alerts mapped to **MITRE ATT&CK** techniques.

Every feature follows the same cycle:
**research an attack → reproduce it in an isolated lab → analyze the traces it leaves → write a detection rule → prove the rule works with tests.**

## 2. Problem

- Security teams (SOC) are flooded with logs and alerts. Finding real attacks among normal activity is slow and manual.
- Detection rules are often written ad hoc, without tests, so nobody knows if they still work or how noisy they are.
- Junior analysts rarely see how a detection system works internally.

## 3. Goals

1. Detect common SSH attacks in Linux authentication logs (MVP).
2. Treat detection rules as code: versioned in Git, declarative (YAML), and covered by automated tests.
3. Produce clear, structured alerts an analyst can act on.
4. Be built to industry standards: clean structure, tests, CI, documentation.
5. Grow incrementally toward a multi-source, correlated, automated SOC pipeline (see Roadmap).

## 4. Non-goals for the MVP

The MVP will **not** include: a web UI, real-time streaming, a database, multiple log sources, an attack lab, LLM features, or cloud deployment. These are planned for later versions.

## 5. Users

- **Primary:** a SOC analyst who wants to scan a log file and get a prioritized list of suspicious activity.
- **Secondary:** a detection engineer who writes and tests new rules.
- **Portfolio audience:** recruiters and interviewers reading the GitHub repo.

## 6. MVP scope (v0.1)

### 6.1 Input
- Linux SSH authentication logs in standard syslog format (e.g. `/var/log/auth.log` from Debian/Ubuntu).
- Sample log files and test fixtures live in the repo (no real or personal data).

### 6.2 Parsing → normalized events
Each relevant log line becomes an `Event` with this schema:

| Field | Type | Example | Notes |
|---|---|---|---|
| `timestamp` | datetime (UTC) | `2026-12-01T03:14:07Z` | syslog lines have no year/timezone; year and timezone come from CLI options (default: current year, UTC) |
| `host` | str | `web-01` | |
| `source` | str | `linux_auth` | |
| `event_type` | enum | `ssh_failed_password` | see list below |
| `user` | str \| null | `admin` | |
| `src_ip` | str \| null | `203.0.113.7` | validated as an IP address |
| `src_port` | int \| null | `52144` | |
| `raw` | str | original line | kept for analyst context |

Supported `event_type` values in the MVP:
`ssh_failed_password`, `ssh_invalid_user`, `ssh_accepted_password`, `ssh_accepted_publickey`.

Lines that do not match any known pattern are **skipped and counted**, never crash the program.

### 6.3 Detection rules (YAML, rules-as-code)
Rules live in `rules/*.yml`. Two rule types in the MVP:

- **threshold** — count matching events grouped by a field within a time window.
- **sequence** — event A happens N times, then event B, from the same group, within a window.

Example (format may be refined during implementation):

```yaml
id: SSH-001
title: SSH brute force from a single source
severity: medium
mitre: [T1110.001]
type: threshold
match:
  event_type: ssh_failed_password
group_by: src_ip
threshold: 10
window: 5m
```

### 6.4 MVP rules

| ID | Detects | Logic (defaults) | Severity | ATT&CK |
|---|---|---|---|---|
| SSH-001 | Brute force | ≥10 failed passwords from one IP in 5 min | medium | T1110.001 |
| SSH-002 | Successful login after brute force | ≥5 failures then a success from the same IP in 10 min | **high** | T1110 + T1078 |
| SSH-003 | Password spraying | ≥5 *distinct* usernames failing from one IP in 10 min | medium | T1110.003 |
| SSH-004 | Direct root login | any successful login as `root` | high | T1078.003 |

### 6.5 Alerts
Each alert contains: `rule_id`, `title`, `severity`, `mitre`, `group` (e.g. the IP), `first_seen`, `last_seen`, `event_count`, and a sample of related raw lines.
Output formats: a readable table in the terminal, and JSON (`--format json`) for machines.

### 6.6 CLI
```
authloom scan --log samples/auth.log --rules rules/ [--format table|json] [--year 2026] [--tz UTC]
```
Exit code `0` = no alerts, `1` = alerts found, `2` = error (useful for automation later).
At the end, print a summary: lines read, events parsed, lines skipped, alerts by severity.

## 7. Acceptance criteria (definition of done for v0.1)

- [ ] Every rule has **at least one positive test** (attack is detected) and **one negative test** (normal activity is not).
- [ ] Malformed, empty, or very long lines never crash the scanner.
- [ ] Files are processed line by line (memory does not grow with file size).
- [ ] Scanning 100,000 lines takes a few seconds on a normal laptop (measure and record the number in the README).
- [ ] Unit tests for the parser cover every supported `event_type`.
- [ ] CI (GitHub Actions) runs linting and tests on every push, and is green.
- [ ] README explains: what it is, how to install, how to run, example output, how to write a rule, architecture diagram, limitations.

## 8. Security considerations ("how would an attacker break this?")

Log content is **attacker-controlled** — an attacker chooses the username they try to log in with. Therefore:

1. **Log injection / forged lines:** a username can contain characters that try to fake extra log entries. Parse strictly and validate fields (e.g. `src_ip` must be a valid IP).
2. **Terminal escape injection:** usernames can contain ANSI escape codes that manipulate the analyst's terminal. Sanitize before printing.
3. **Unsafe YAML:** load rules only with a safe loader (never a loader that can execute code).
4. **ReDoS (regex denial of service):** use simple, anchored regular expressions; add a test with a long hostile line.
5. **Resource exhaustion:** stream files; cap the number of raw lines stored per alert and the size of in-memory state per group.
6. **No `eval`/`exec`** anywhere, including in rule evaluation.

## 9. Tech stack

- **Python 3.12+**, standard library first.
- `PyYAML` (rules), `pytest` (tests), `ruff` (linting/formatting).
- Optional: `rich` for the terminal table.
- `pyproject.toml` for packaging; a virtual environment (`venv`) for dependencies.
- GitHub + GitHub Actions for CI.

## 10. Proposed repository structure

```
authloom/
├── src/authloom/
│   ├── cli.py            # command-line entry point
│   ├── models.py         # Event and Alert data classes
│   ├── parsers/
│   │   └── linux_auth.py # auth.log → Event
│   ├── rules.py          # load and validate YAML rules
│   ├── engine.py         # run rules over events
│   ├── detectors/
│   │   ├── threshold.py
│   │   └── sequence.py
│   └── output.py         # table / JSON output, sanitization
├── rules/                # detection rules (YAML)
├── samples/              # example log files
├── tests/
│   └── fixtures/         # small log files for each test case
├── docs/
│   ├── PRD.md
│   ├── DECISIONS.md
│   └── writeups/         # research write-ups (from v0.2)
├── .github/workflows/ci.yml
├── pyproject.toml
└── README.md
```

## 11. Roadmap

| Version | Theme | Key deliverables |
|---|---|---|
| **v0.1 — MVP** | Detection basics | auth.log parser, 4 SSH rules, CLI, JSON alerts, tests, CI, README |
| **v0.2** | Research lab | Docker lab (SSH target + attacker), reproduce attacks, first write-ups; second source: web server access logs (scanning, path traversal, SQL injection attempts) |
| **v0.3** | Detection-as-code maturity | subset of the **Sigma** rule standard, ATT&CK coverage report, `--follow` mode for live logs, benchmark at 1M lines, SQLite storage |
| **v0.4** | Correlation & scale | multi-step attack chains across sources, process/audit logs (auditd), simple web dashboard |
| **v0.5** | Intelligence & AI | LLM alert summaries **with prompt-injection defenses** (logs are attacker-controlled), email-threat module, cloud audit logs |
| **v1.0** | Product exploration | choose a niche (e.g. small businesses, or monitoring AI agents) |

## 12. Open questions

1. ~~Final project name?~~ ✅ Decided: **AuthLoom** (see DECISIONS.md, ADR-002).
2. Default thresholds — keep the values above, or make them configurable per environment from day one?
3. Timestamps: is "year + timezone from CLI options" good enough for the MVP?
4. License for the public repo (MIT suggested).

---

## 13. Working agreement for the AI coding assistant

The owner is learning. Code must be something she understands line by line and can explain in an interview.

1. Work **one small task at a time**, in the order of the milestone plan. Do not implement future versions.
2. Before writing code, **explain the plan in plain language** and wait for approval.
3. **Write or update tests together with the code.** Run them and show the result.
4. **Do not add dependencies** beyond those listed in section 9 without asking.
5. Prefer simple, readable code over clever code. Add short comments where logic is not obvious.
6. After each task, summarize: what changed, why, and **one security question** about it.
7. Never put secrets, real personal data, or real attack targets in the repo.
