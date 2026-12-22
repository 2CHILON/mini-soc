# MiniSOC

[![Tests](https://github.com/2CHILON/mini-soc/actions/workflows/tests.yml/badge.svg)](https://github.com/2CHILON/mini-soc/actions/workflows/tests.yml)

A small security monitoring system (SIEM). It collects logs, looks for attacks and sends alerts by email. A dashboard shows who is attacking, how and from where.

**Status:** in development, built in small steps that are each tested and reviewed in a pull request. An attack simulator is next.

## How it fits together

```text
log files -> agent -> Redis -> parser -> OpenSearch -> API -> dashboard
                                          ^      ^
                                          |      |
                    Sigma rules -> detector      enricher -> email
                                                 ^
                                                 |
                            GeoLite2, AbuseIPDB, VirusTotal
```

| Part | Job | Status |
|---|---|---|
| Agent | Reads log files and sends new entries to Redis, unchanged | Working |
| Redis | Holds raw logs until they are processed | Working |
| Parser | Turns raw logs into events in one common format | Working |
| OpenSearch | Stores and searches events and alerts | Working |
| Detector | Checks events with Sigma rules and saves alerts | Working |
| Enricher | Adds locations and threat intelligence to alerts, and emails them | Working |
| API | Gives alerts and events to the dashboard, after a login | Working |
| Dashboard | Shows the alerts in the browser, and passes requests on to the API | Working |

## Run it

You need Docker Desktop running, with about 4 GB of free memory.

1. Copy the settings file: `cp .env.example .env`
2. Open `.env` and set the first three passwords.
3. Copy the example logs: `mkdir logs`, then `cp samples/* logs`
4. Start the services: `docker compose up -d --build --wait`
5. See what was stored: `docker compose exec parser python main.py --summary`
6. See the alerts, about 15 seconds later: `docker compose exec detector python main.py --alerts`
7. Open the dashboard at <http://localhost:8080> and log in as `admin`, with `DASHBOARD_ADMIN_PASSWORD` from `.env`.
8. Optional: add [keys](#adding-context-to-alerts) for real locations, threat intelligence and email.
9. Stop them and free the memory: `docker compose down`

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
| Impossible travel: two logins faster than 1,000 km/h apart | High | [T1078](https://attack.mitre.org/techniques/T1078/) Valid Accounts |
| Login from new country: not used by the account in 90 days | Medium | [T1078](https://attack.mitre.org/techniques/T1078/) Valid Accounts |

The last two compare a login with earlier ones, which Sigma cannot describe. They are code, in `enricher/logins.py`.

The detector looks for new events every 5 seconds. It remembers its place, so logs that arrive late are still checked.

A scan can match a rule thousands of times. Matches with the same host, IP address and changed account become one alert with a count, until there is an hour without any. SSH brute force groups by IP address only, until 5 minutes pass.

To add or change a rule, edit the files and run `docker compose restart detector`. New and changed rules also check the events that are already stored. If a rule has a mistake, `docker compose logs detector` says what it is.

**Limits:**
- Rules use the field names of the common format, so public Sigma rules need their field names changed first.
- Of Sigma's correlation types, only `event_count` is supported.
- VPNs and mobile networks can look like travel. So can one account name that several people use.
- The first country of an account is taken as normal, because there is nothing to compare it with.
- Web rules see the URL and browser name. Attacks inside a form are not in access logs.

## Adding context to alerts

The enricher adds where each address is and what others report about it, then emails the alert. Every part is optional and is skipped without its key. The keys go in `.env`, as described in `.env.example`.

| Service | Adds | Free limit |
|---|---|---|
| [MaxMind GeoLite2](https://www.maxmind.com/en/geolite2/signup) | Country and city | 30 downloads a day, 1 needed every 3 days |
| [AbuseIPDB](https://www.abuseipdb.com/account/api/keys) | How sure others are that an address attacks, 0 to 100% | 1,000 checks a day |
| [VirusTotal](https://www.virustotal.com/gui/my-apikey) | How many security companies call it malicious | 500 checks a day, 4 a minute, not for commercial use |
| Email, such as Gmail with an [app password](https://support.google.com/accounts/answer/185833) | Alerts in your inbox | |

After changing `.env`, run `docker compose up -d`. Then check the keys:

- `docker compose exec enricher python main.py --lookup 8.8.8.8`
- `docker compose exec enricher python main.py --test-email`

The first alert is emailed at once. More within 5 minutes share the next email. `ALERT_EMAIL_LEVEL` sets the lowest level that is sent.

Locations are looked up on your computer. Only public addresses found in alerts are sent to AbuseIPDB and VirusTotal, and their answers are kept for a day.

**Limits:**
- An alert waits up to 2 minutes for a busy service, then is sent without its answer.
- Alerts that were handled before a key was added are not looked up again.
- A location is an estimate, and can be far off for mobile networks and VPNs.

## Using the dashboard

Open <http://localhost:8080>. The page loads new data every 30 seconds.

| Part | Shows |
|---|---|
| Alert timeline | New alerts over time, by level |
| Where alerts come from | A world map. Larger circles mean more alerts |
| Top attacking IPs | The addresses with the most alerts. Choose one to filter the list |
| MITRE ATT&CK techniques | The attack methods behind the alerts |
| Alerts | Every alert, by level, status or address. Open one for its details and original logs |

The buttons at the top choose the period. Times are in your own time zone.

There are two accounts. A login lasts 12 hours.

| Username | Can do | Password in `.env` |
|---|---|---|
| `admin` | See everything, change the status of alerts | `DASHBOARD_ADMIN_PASSWORD` |
| `viewer` | See everything | `DASHBOARD_VIEWER_PASSWORD`, off while empty |

After 10 wrong passwords, an address must wait up to 15 minutes. Sessions are kept in memory, so restarting the API logs everyone out.

**Limits:**
- An alert shows up to 10 of its logs.
- A closed alert stays closed, even if the same attack continues.
- In Docker Desktop all visitors have the same address, so they share the limit on wrong passwords.

## Using the API

The dashboard gets everything from this API, and your own scripts can too. Log in to the dashboard, then try it at <http://localhost:8080/docs>.

| Request | Answer |
|---|---|
| `GET /api/stats` | Counts, timeline, top addresses and their locations |
| `GET /api/alerts` | Alerts, by level, status, address or period |
| `GET /api/alerts/{id}` | One alert with its original logs |
| `PATCH /api/alerts/{id}` | Set the status to `open`, `investigating` or `closed` |
| `GET /api/events` | Events, by type, host, user, address, period or words in the log |

Lists go up to 10,000 results. Use the filters to reach older ones.

## Tests

| Command | What it tests |
|---|---|
| `docker compose run --rm --build agent-tests` | The agent, with a real Redis |
| `docker compose run --rm --build parser-tests` | The parser, with a real Redis and OpenSearch |
| `docker compose run --rm --build detector-tests` | The detector and every rule, with a real OpenSearch |
| `docker compose run --rm --build enricher-tests` | The enricher, with a real OpenSearch and pretend outside services |
| `docker compose run --rm --build api-tests` | The API and its logins, with alerts from the real parser, detector and enricher |
| `docker compose run --rm --build dashboard-tests` | The dashboard, in a pretend browser with fixed answers |

Tests use their own Redis databases and OpenSearch indexes, so your collected logs are safe. GitHub runs all six on every pull request, and checks that the dashboard starts and reaches the API.

## Security

Redis, OpenSearch and the dashboard need a password and accept connections only from your own computer. The API can only be reached through the dashboard. OpenSearch uses a self-signed demo certificate, which is for local use only.

The dashboard shows logs only as text, and the browser is told to run no scripts but its own. So an attacker cannot hide a script in a log.

The agent runs without root rights and can only read the logs folder.

Keys and passwords belong only in `.env`, which Git ignores. If one is ever committed, make a new one and switch the old one off first. Deleting it from the repository is not enough, because the history and other copies still have it.

## Sample data

The text and JSON samples are invented and use IP addresses reserved for documentation. No location database has these, so `enricher/demo-locations.toml` gives them invented places, marked as demo. `samples/windows-security.evtx` is a test file from the [evtx project](https://github.com/omerbenamram/evtx) (MIT/Apache-2.0).

## Credits

This product includes GeoLite Data created by MaxMind, available from https://www.maxmind.com. The database is downloaded with your own key and is not part of this repository.

The world map is from [Natural Earth](https://www.naturalearthdata.com), through [world-atlas](https://github.com/topojson/world-atlas).
