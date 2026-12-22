# MiniSOC

[![Tests](https://github.com/2CHILON/mini-soc/actions/workflows/tests.yml/badge.svg)](https://github.com/2CHILON/mini-soc/actions/workflows/tests.yml)

A small security monitoring system (SIEM). It will collect logs, look for attacks and show alerts on a dashboard.


**Status:** in development, built in small steps that are each tested and reviewed in a pull request. Logs are collected, turned into one common format and checked for attacks. The API and dashboard are still to come.
## How it fits together

```text
log files -> agent -> Redis -> parser -> OpenSearch -> API -> dashboard
                                            ^  |
                                     alerts |  | events
                                            |  v
                              Sigma rules -> detector
```

| Part | Job | Status |
|---|---|---|
| Agent | Reads log files and sends new entries to Redis, unchanged | Working |
| Redis | Holds raw logs until they are processed | Working |
| Parser | Turns raw logs into events in one common format | Working |
| OpenSearch | Stores and searches events and alerts | Working |
| Detector | Checks events with Sigma rules and saves alerts | Working |
| API and dashboard | Show the alerts | Planned |

## Run it

You need Docker Desktop running, with about 4 GB of free memory.

1. Copy the settings file: `cp .env.example .env`
2. Open `.env` and set both passwords.
3. Copy the example logs: `mkdir logs`, then `cp samples/* logs`
4. Start the services: `docker compose up -d --build --wait`
5. See what was stored: `docker compose exec parser python main.py --summary`
6. See the alerts, about 10 seconds later: `docker compose exec detector python main.py --alerts`
7. Stop them and free the memory: `docker compose down`

Your data is kept when you stop. `docker compose down -v` deletes it.

## Collecting logs

The agent watches the `logs` folder, which Git ignores. `agent/sources.toml` lists the files to watch. After editing it, run `docker compose restart agent`.

| Log | File | How it is read |
|---|---|---|
| Linux logins | `auth.log` | Line by line as it grows |
| Nginx or Apache access | `access.log` | Line by line as it grows |
| Windows events | `.evtx` or `.json` export | As one complete file |

Each entry goes to the Redis stream `logs:raw` with the host, log type, collection time and an ID. The agent saves its place in Redis in the same transaction as the entries, so a restart neither loses nor repeats them.

**Limits:**
- Lines written just before a log file is rotated can be missed if the agent has not read them yet.
- A changed Windows export is sent again in full. Repeated events keep the same ID, so later steps can drop them.
- JSON exports can be up to 20 MB. Use EVTX for larger ones.

## The common format

Each source writes logs in its own way. The parser turns them all into events with the same field names, so one detection rule can cover every source.

| Field | Meaning |
|---|---|
| `timestamp` | When it happened, in UTC |
| `host` | The machine the log came from |
| `event_type` | What happened, see below |
| `user` | Who did it, or who tried to log in |
| `target_user`, `group` | The account and group that were changed |
| `src_ip` | Where the connection came from |
| `raw` | The original log |

Event types are `login_success`, `login_failed`, `sudo_command`, `sudo_failed`, `user_created`, `group_member_added`, `web_request` and `other`. A log that cannot be understood is kept as `unparsed`. The remaining fields are listed in `parser/store.py`.

A log leaves Redis only after OpenSearch has stored it. Repeats have the same ID and are stored once.

**Limits:**
- Linux login logs often leave out the time zone. Set `SYSLOG_TIMEZONE` in `.env` if the servers do not use UTC.
- Windows JSON must have the layout made by [evtx_dump](https://github.com/omerbenamram/evtx). For other exports, use EVTX.
- Events are kept until you delete them.

## Detecting attacks

The rules are in `detector/rules`, written in [Sigma](https://sigmahq.io), a rule format that many security tools share. Each one is mapped to [MITRE ATT&CK](https://attack.mitre.org), a public list of attack methods.

| Rule | Level | MITRE ATT&CK |
|---|---|---|
| SSH brute force: more than 10 failed logins from one IP in 5 minutes | High | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) Password Guessing |
| SQL injection in URL | High | [T1190](https://attack.mitre.org/techniques/T1190/) Exploit Public-Facing Application |
| Path traversal in URL | Medium | [T1190](https://attack.mitre.org/techniques/T1190/) Exploit Public-Facing Application |
| Web scanner user agent | Medium | [T1595.002](https://attack.mitre.org/techniques/T1595/002/) Vulnerability Scanning |
| User added to admin group | High | [T1098.007](https://attack.mitre.org/techniques/T1098/007/) Additional Local or Domain Groups |
| User account created | Low | [T1136](https://attack.mitre.org/techniques/T1136/) Create Account |

The detector looks for new events every 5 seconds. It remembers its place, so logs that arrive late are still checked.

A scan can match a rule thousands of times. Matches with the same host, IP address and changed account become one alert with a count, until there is an hour without any. SSH brute force groups by IP address only, until 5 minutes pass.

To add or change a rule, edit the files and run `docker compose restart detector`. New and changed rules also check the events that are already stored. If a rule has a mistake, `docker compose logs detector` says what it is.

**Limits:**
- Rules use the field names of the common format, so public Sigma rules need their field names changed first.
- Of Sigma's correlation types, only `event_count` is supported.
- Web rules see the URL and browser name. Attacks inside a form are not in access logs.

## Tests

| Command | What it tests |
|---|---|
| `docker compose run --rm --build agent-tests` | The agent, with a real Redis |
| `docker compose run --rm --build parser-tests` | The parser, with a real Redis and OpenSearch |
| `docker compose run --rm --build detector-tests` | The detector and every rule, with a real OpenSearch |

Tests use their own Redis databases and OpenSearch indexes, so your collected logs are safe. GitHub runs all three on every pull request.

## Security

Redis and OpenSearch need a password and accept connections only from your own computer. OpenSearch uses a self-signed demo certificate, which is for local use only.

The agent runs without root rights and can only read the logs folder.

## Sample data

The text and JSON samples are invented and use IP addresses reserved for documentation. `samples/windows-security.evtx` is a test file from the [evtx project](https://github.com/omerbenamram/evtx) (MIT/Apache-2.0).
