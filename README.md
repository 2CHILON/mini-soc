# MiniSOC

[![Tests](https://github.com/2CHILON/mini-soc/actions/workflows/tests.yml/badge.svg)](https://github.com/2CHILON/mini-soc/actions/workflows/tests.yml)

A small security monitoring system (SIEM). It will collect logs, look for attacks and show alerts on a dashboard.

**Status:** in development, built in small steps that are each tested and reviewed in a pull request. Logs are collected, turned into one common format and stored.

## How it fits together

```text
log files -> agent -> Redis -> parser -> OpenSearch -> API -> dashboard
                                             ^
                                             |
                                      detection rules
```

| Part | Job | Status |
|---|---|---|
| Agent | Reads log files and sends new entries to Redis, unchanged | Working |
| Redis | Holds raw logs until they are processed | Working |
| Parser | Turns raw logs into events in one common format | Working |
| OpenSearch | Stores and searches events and alerts | Working |
| Everything else | Detects and displays | Planned |

## Run it

You need Docker Desktop running, with about 4 GB of free memory.

1. Copy the settings file: `cp .env.example .env`
2. Open `.env` and set both passwords.
3. Copy the example logs: `mkdir logs`, then `cp samples/* logs`
4. Start the services: `docker compose up -d --build --wait`
5. See what was stored: `docker compose exec parser python main.py --summary`
6. Stop them and free the memory: `docker compose down`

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

## Tests

| Command | What it tests |
|---|---|
| `docker compose run --rm --build agent-tests` | The agent, with a real Redis |
| `docker compose run --rm --build parser-tests` | The parser, with a real Redis and OpenSearch |

Tests use their own Redis databases and OpenSearch index, so your collected logs are safe. GitHub runs both on every pull request.

## Security

Redis and OpenSearch need a password and accept connections only from your own computer. OpenSearch uses a self-signed demo certificate, which is for local use only.

The agent runs without root rights and can only read the logs folder.

## Sample data

The text and JSON samples are invented and use IP addresses reserved for documentation. `samples/windows-security.evtx` is a test file from the [evtx project](https://github.com/omerbenamram/evtx) (MIT/Apache-2.0).
