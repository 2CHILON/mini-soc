"""The pretend break-in: which log lines each step of it leaves behind.

Nothing here connects to anything. Every address is in a range that is reserved for
documentation, so none of them belongs to a real computer.
"""

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone

# Their places are in enricher/demo-locations.toml.
OFFICE = "198.51.100"  # Kenya
SCANNER = "192.0.2"  # Brazil
INTRUDER = "203.0.113"  # Netherlands

STAFF = ("amina", "brian", "carol", "david", "esther", "felix")
GUESSED = ("root", "admin", "test", "oracle", "postgres", "ubuntu", "git")
FAILED_LOGINS = 14

BROWSER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
NIKTO = "Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:000001)"
NMAP = "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)"
DOMAIN_SID = "S-1-5-21-1004336348-1177238915-682003330"


@dataclass(frozen=True)
class Entry:
    source: str  # Which log it goes to: linux, web or windows
    write: Callable[[datetime], str]  # Turns the current time into the log text
    wait: float = 1  # Seconds until the next entry


@dataclass(frozen=True)
class Step:
    title: str
    entries: list[Entry]
    # The alerts this step should cause: (title, MITRE ATT&CK technique)
    alerts: list[tuple[str, str]] = field(default_factory=list)


def plan(random):
    """Return the steps of one break-in. Names and addresses differ each time.

    MiniSOC adds repeats of the same attack to the alert it already has. With new
    names and addresses, every run makes new alerts.
    """
    office = f"{OFFICE}.{random.randint(1, 254)}"
    scanner = f"{SCANNER}.{random.randint(1, 254)}"
    intruder = f"{INTRUDER}.{random.randint(1, 254)}"
    victim = f"{random.choice(STAFF)}{random.randint(10, 99)}"
    backdoor = f"support{random.randint(100, 999)}"
    member_id = f"{DOMAIN_SID}-{random.randint(1100, 9999)}"

    guesses = [random.choice(GUESSED) for _ in range(FAILED_LOGINS - 1)] + [victim]
    return [
        Step(
            "A normal day: staff use the website and log in from Kenya",
            [
                web(office, "/"),
                web(office, "/products?id=7"),
                ssh(f"Accepted publickey for {victim} from {office} port 50122 ssh2"),
            ],
        ),
        Step(
            "An attacker in Brazil scans the website for weak spots",
            [
                web(scanner, "/", agent=NMAP),
                web(scanner, "/.env", 404, NIKTO),
                web(scanner, "/admin.php", 404, NIKTO),
                web(scanner, "/backup.zip", 404, NIKTO),
            ],
            [("Web Scanner User Agent", "T1595.002")],
        ),
        Step(
            "The attacker tries to read system files and the database",
            [
                web(scanner, "/download?file=../../../../etc/passwd", 403),
                web(scanner, "/download?file=..%2f..%2f..%2fetc%2fshadow", 403),
                web(scanner, "/products?id=7%27%20OR%20%271%27=%271"),
                web(scanner, "/products?id=7+UNION+SELECT+name,password+FROM+users--", 500),
            ],
            [("Path Traversal in URL", "T1190"), ("SQL Injection in URL", "T1190")],
        ),
        Step(
            "From the Netherlands, passwords are guessed until one works",
            [ssh(_failed(name, victim, intruder)) for name in guesses]
            + [ssh(f"Accepted password for {victim} from {intruder} port 41822 ssh2")],
            [
                ("SSH Brute Force", "T1110.001"),
                ("Login From New Country", "T1078"),
                ("Impossible Travel", "T1078"),
            ],
        ),
        Step(
            "The attacker makes a hidden way back in on the Linux server",
            [
                linux(
                    "sudo",
                    f"   {victim} : TTY=pts/1 ; PWD=/home/{victim} ; USER=root ; "
                    f"COMMAND=/usr/sbin/useradd -m {backdoor}",
                ),
                linux(
                    "useradd[2290]",
                    f"new user: name={backdoor}, UID=1002, GID=1002, "
                    f"home=/home/{backdoor}, shell=/bin/bash, from=/dev/pts/1",
                ),
                linux("usermod[2297]", f"add '{backdoor}' to group 'sudo'"),
            ],
            [("User Account Created", "T1136"), ("User Added to Admin Group", "T1098.007")],
        ),
        Step(
            "The same is done on a Windows computer",
            [Entry("windows", lambda now: _windows(now, victim, intruder, backdoor, member_id))],
            [("User Account Created", "T1136"), ("User Added to Admin Group", "T1098.007")],
        ),
    ]


# One line for each kind of log


def linux(program, message):
    return Entry("linux", lambda now: f"{now.isoformat()} linux-01 {program}: {message}")


def ssh(message):
    return linux("sshd[2200]", message)


def web(ip, url, status=200, agent=BROWSER):
    return Entry(
        "web",
        lambda now: f'{ip} - - [{now:%d/%b/%Y:%H:%M:%S %z}] "GET {url} HTTP/1.1" '
        f'{status} 512 "-" "{agent}"',
    )


def _failed(name, victim, ip):
    # sshd says so when an account does not exist.
    unknown = "" if name in ("root", victim) else "invalid user "
    return f"Failed password for {unknown}{name} from {ip} port 41000 ssh2"


def _windows(now, victim, intruder, backdoor, member_id):
    """A Windows export, in the JSON layout made by evtx_dump."""
    subject = {"SubjectUserName": victim, "SubjectDomainName": "WIN-01"}
    login = {"TargetUserName": victim, "LogonType": 10, "IpAddress": intruder}
    created = {"TargetUserName": backdoor, "TargetDomainName": "WIN-01"} | subject
    added = {
        "MemberSid": member_id,
        "TargetUserName": "Administrators",
        "TargetSid": "S-1-5-32-544",
    } | subject
    time = now.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    events = [
        {
            "Event": {
                "System": {
                    "Provider": {
                        "#attributes": {"Name": "Microsoft-Windows-Security-Auditing"}
                    },
                    "EventID": code,
                    "TimeCreated": {"#attributes": {"SystemTime": time}},
                    "Channel": "Security",
                    "Computer": "WIN-01",
                },
                "EventData": data,
            }
        }
        for code, data in ((4624, login), (4720, created), (4732, added))
    ]
    return json.dumps(events, indent=2)
