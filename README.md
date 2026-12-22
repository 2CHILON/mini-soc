# MiniSOC

A small security monitoring system (SIEM). It will collect logs, look for attacks and show alerts on a dashboard.

**Status:** in development. Log collection works. Parsing, detection and the dashboard are still to come.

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
| Redis | Holds raw logs until they are processed | Set up |
| OpenSearch | Stores and searches events and alerts | Set up |
| Everything else | Parses, detects and displays | Planned |

## Run it

You need Docker Desktop running, with about 4 GB of free memory.

1. Copy the settings file: `cp .env.example .env`
2. Open `.env` and set both passwords.
3. Copy the example logs: `mkdir logs`, then `cp samples/* logs`
4. Start the services: `docker compose up -d --build --wait`
5. Stop them and free the memory: `docker compose down`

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

## Tests

`docker compose run --rm --build agent-tests` runs the tests against a real Redis, in a database separate from your collected logs.

## Security

Redis and OpenSearch need a password and accept connections only from your own computer. OpenSearch uses a self-signed demo certificate, which is for local use only.

The agent runs without root rights and can only read the logs folder.

## Sample data

The text and JSON samples are invented and use IP addresses reserved for documentation. `samples/windows-security.evtx` is a test file from the [evtx project](https://github.com/omerbenamram/evtx) (MIT/Apache-2.0).
