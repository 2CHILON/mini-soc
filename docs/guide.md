# MiniSOC guide

How each part works, how to set it up and what its limits are. For an overview and a quick start, see the [README](../README.md).

- [Collecting logs](#collecting-logs)
- [The common format](#the-common-format)
- [Detecting attacks](#detecting-attacks)
- [Adding context to alerts](#adding-context-to-alerts)
- [Using the dashboard](#using-the-dashboard)
- [Using the API](#using-the-api)
- [The attack simulator](#the-attack-simulator)
- [Sample logs](#sample-logs)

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

The rules are in `detector/rules`, written in [Sigma](https://sigmahq.io), a rule format that many security tools share. Each one is mapped to [MITRE ATT&CK](https://attack.mitre.org), a public list of attack methods. The [README](../README.md#what-it-detects) lists all eight.

Two rules, impossible travel and login from a new country, compare a login with earlier ones, which Sigma cannot describe. They are code, in `enricher/logins.py`.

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

## The attack simulator

`docker compose run --rm --build simulator` writes the logs of one pretend break-in, line by line, over about 30 seconds. Add `--fast` to write them all at once.

- It adds lines to `logs/auth.log` and `logs/access.log`, and replaces `logs/simulated-attack.json`, a Windows export. Lines that were already there are kept.
- Its container has no network, so it cannot reach any computer.
- Names and addresses differ on each run, so every run makes 10 new alerts.
- All addresses are reserved for documentation. Their places are invented and marked as demo.
- With email set up, you get the alerts by email too.

To clear the demo from the dashboard, run `docker compose down -v`. This deletes **all** stored events and alerts. Then delete the simulated logs from the `logs` folder, or they are read again.

## Sample logs

The text and JSON samples are invented and use IP addresses reserved for documentation. No location database has these, so `enricher/demo-locations.toml` gives them invented places, marked as demo. `samples/windows-security.evtx` is a test file from the [evtx project](https://github.com/omerbenamram/evtx) (MIT/Apache-2.0).

To try them, run `cp samples/* logs`. This replaces logs with the same names. The samples keep their original dates.
