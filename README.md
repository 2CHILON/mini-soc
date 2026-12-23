# MiniSOC

[![Tests](https://github.com/2CHILON/mini-soc/actions/workflows/tests.yml/badge.svg)](https://github.com/2CHILON/mini-soc/actions/workflows/tests.yml)

A small security monitoring system (SIEM). It collects logs from Linux, web servers and Windows, detects attacks, and shows who is attacking, how and from where. It runs on one computer with Docker, or on AWS.

![The MiniSOC dashboard, with an alert timeline, a world map, the top attacking addresses, MITRE ATT&CK techniques and a list of alerts](docs/images/dashboard.png)

*The attack in these pictures is simulated. The addresses are reserved for documentation, and their places are invented.*

## What it does

- **Collects** login logs, Nginx and Apache access logs, and Windows events
- **Translates** them into one common format, so one rule covers every source
- **Detects** attacks with rules in [Sigma](https://sigmahq.io), a format shared by many security tools
- **Explains** each alert with its [MITRE ATT&CK](https://attack.mitre.org) technique, its location and what others report about the address
- **Alerts** by email, and on a dashboard where each alert can be investigated and closed

## Try it

You need Git, and Docker Desktop running with about 4 GB of free memory.

1. Get the code: `git clone https://github.com/2CHILON/mini-soc.git`, then `cd mini-soc`
2. Copy the settings file: `cp .env.example .env`
3. Open `.env` and set `REDIS_PASSWORD`, `OPENSEARCH_INITIAL_ADMIN_PASSWORD` and `DASHBOARD_ADMIN_PASSWORD`. The file says what each one needs.
4. Start MiniSOC: `docker compose up -d --build --wait`
5. Open <http://localhost:8080> and log in as `admin` with your `DASHBOARD_ADMIN_PASSWORD`.
6. Attack it: `docker compose run --rm --build simulator`

Within a minute, 10 alerts appear on the dashboard. To stop MiniSOC, run `docker compose down`. Your data is kept.

## The simulated attack

The simulator writes the logs that a real break-in would leave behind. It has no network access, so it cannot attack anything.

| Step | What happens | Alerts |
|---|---|---|
| 1 | A normal day: staff use the website and log in from Kenya | None |
| 2 | An attacker in Brazil scans the website for weak spots | Web scanner |
| 3 | The attacker tries to read system files and the database | Path traversal, SQL injection |
| 4 | From the Netherlands, passwords are guessed until one works | SSH brute force, login from new country, impossible travel |
| 5 | The attacker makes a hidden way back in on the Linux server | Account created, added to admin group |
| 6 | The same is done on a Windows computer | Account created, added to admin group |

Opening an alert shows the evidence. Here, 14 failed logins from one address:

![Details of an SSH brute force alert: its times, host, users, address, MITRE ATT&CK technique and the original log lines](docs/images/alert.png)

## What it detects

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

The first six are Sigma rules, in `detector/rules`. The last two compare a login with earlier ones, which Sigma cannot describe, so they are Python code.

## How it fits together

```mermaid
flowchart LR
    simulator([Simulator]) -.-> logs[/Log files/]
    logs --> agent[Agent]
    agent --> redis[(Redis)]
    redis --> parser[Parser]
    parser --> opensearch[(OpenSearch)]
    rules[/Sigma rules/] --> detector[Detector]
    detector <--> opensearch
    enricher[Enricher] <--> opensearch
    intel[/GeoLite2, AbuseIPDB, VirusTotal/] --> enricher
    enricher --> email([Email])
    opensearch --> api[API]
    api --> dashboard[Dashboard]
```

| Part | Job | Built with |
|---|---|---|
| Agent | Reads log files and sends new entries on, unchanged | Python |
| Queue | Holds logs until they are processed, so none are lost if a later part stops | Redis Streams |
| Parser | Turns raw logs into events in one common format | Python |
| Storage | Stores and searches events and alerts | OpenSearch |
| Detector | Checks events with the rules and saves alerts | Python, pySigma |
| Enricher | Adds locations and threat intelligence, finds unusual logins, sends email | Python |
| API | Gives alerts and events to the dashboard, after a login | FastAPI |
| Dashboard | Shows the alerts in the browser | React, Recharts, Nginx |

Everything runs in containers with Docker Compose, the same way on a laptop and on AWS. The [guide](docs/guide.md) explains each part, its settings and its limits, including how to use your own logs and set up email.

## On AWS

One template, `aws/template.yml`, builds everything with CloudFormation. The server is started for a demo and turns itself off after 3 hours.

```mermaid
flowchart LR
    visitor([Visitor]) -- HTTPS --> cloudfront[CloudFront]
    subgraph aws [AWS]
        cloudfront -- private link --> ec2[EC2 server running MiniSOC]
        ssm[(Parameter Store)] -- passwords and keys --> ec2
        budget[AWS Budgets]
    end
    owner([Owner]) -- Session Manager --> ec2
    budget -- email --> owner
    github[GitHub] -- newest code at every start --> ec2
```

| Service | Job | Why this one |
|---|---|---|
| EC2, EBS | The server and its encrypted disk | The server is billed only while it runs |
| CloudFront | The public HTTPS link | Visitors never connect to the server itself |
| Session Manager | A terminal on the server | No SSH port or key to attack or steal |
| Parameter Store | Keeps passwords and keys, encrypted | They stay out of GitHub and the template |
| IAM | Gives the server its own role | It can read its own settings and no other secrets |
| Budgets | Warns by email about spending | Counts what credits pay for too |
| CloudFormation | Builds and deletes it all | The whole setup is code, reviewed and tested like the rest |

It costs about $0.10 for each hour it runs, plus $2.40 a month for the disk. Managed OpenSearch, a load balancer and a NAT gateway were left out, because they are billed even when nobody uses them.

The [AWS guide](docs/aws.md) has the setup, the costs and the limits.

## Security

**On your computer:** Redis, OpenSearch and the dashboard need a password and accept connections only from your own computer. The API can only be reached through the dashboard.

**On AWS:** the firewall lets in CloudFront only, and visitors need HTTPS and a password. Redis and OpenSearch cannot be reached from outside the server.

OpenSearch uses a self-signed demo certificate, which is only safe because nothing outside the server or computer can reach it.

The dashboard shows logs only as text, and the browser is told to run no scripts but its own. So an attacker cannot hide a script in a log.

The agent runs without root rights and can only read the logs folder.

Keys and passwords belong only in `.env`, which Git ignores. If one is ever committed, make a new one and switch the old one off first. Deleting it from the repository is not enough, because the history and other copies still have it.

## Tests

| Command | What it tests |
|---|---|
| `docker compose run --rm --build agent-tests` | The agent, with a real Redis |
| `docker compose run --rm --build parser-tests` | The parser, with a real Redis and OpenSearch |
| `docker compose run --rm --build detector-tests` | The detector and every rule, with a real OpenSearch |
| `docker compose run --rm --build enricher-tests` | The enricher, with a real OpenSearch and pretend outside services |
| `docker compose run --rm --build api-tests` | The API and its logins, with alerts from the real parser, detector and enricher |
| `docker compose run --rm --build dashboard-tests` | The dashboard, in a pretend browser with fixed answers |
| `docker compose run --rm --build simulator-tests` | The whole attack, through the real agent code, parser, detector and enricher. Every rule must give its alert |
| `docker compose run --rm --build aws-tests` | The AWS template and start script, without an AWS account. They fail if the firewall opens or the automatic shutdown is removed |

Tests use their own Redis databases and OpenSearch indexes, so your collected logs are safe. GitHub runs all eight on every pull request, and checks that the dashboard starts and reaches the API.

## Limits

- It is a learning project for one computer or server, not a replacement for a full SIEM.
- It watches files in one folder. It does not collect logs over the network.
- Web rules see the URL and browser name. Attacks inside a form are not in access logs.

The [guide](docs/guide.md) lists the limits of each part.

## Credits

This product includes GeoLite Data created by MaxMind, available from https://www.maxmind.com. The database is downloaded with your own key and is not part of this repository.

The world map is from [Natural Earth](https://www.naturalearthdata.com), through [world-atlas](https://github.com/topojson/world-atlas).

`samples/windows-security.evtx` is a test file from the [evtx project](https://github.com/omerbenamram/evtx) (MIT/Apache-2.0).
