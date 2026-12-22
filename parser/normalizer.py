"""Turn raw log entries into events that all share one format.

Every event has a timestamp, host, source_type, event_type and the raw log. Other
fields, such as user and src_ip, are only present when the log contains them. The
full list of fields is MAPPING in store.py.

Nothing is dropped: a log that cannot be understood becomes an "unparsed" event.
"""

import ipaddress
import json
import logging
import re
from datetime import datetime, timedelta, timezone
from urllib.parse import unquote

log = logging.getLogger("parser.normalizer")

# The most copies made from one "message repeated N times" line.
MAX_REPEATS = 1000


class Unparsed(Exception):
    """The log does not have the layout expected for its type."""


def to_events(fields, syslog_zone=timezone.utc):
    """Return (event ID, event) pairs for one entry from the Redis stream.

    This is one pair, except when the log says that a message was repeated.
    """
    base = {
        "timestamp": fields["collected_at"],
        "collected_at": fields["collected_at"],
        "host": fields["host"],
        "source_type": fields["source_type"],
        "path": fields["path"],
        "raw": fields["raw"],
    }
    repeats = 1
    try:
        if fields["source_type"] == "linux_auth":
            collected_at = datetime.fromisoformat(fields["collected_at"])
            parsed, repeats = parse_linux_auth(fields["raw"], collected_at, syslog_zone)
        elif fields["source_type"] == "web_access":
            parsed = parse_web_access(fields["raw"])
        elif fields["source_type"] == "windows_event":
            parsed = parse_windows_event(fields["raw"])
        else:
            raise Unparsed(f"unknown source type {fields['source_type']!r}")
    except Unparsed as error:
        parsed = {"event_type": "unparsed", "parse_error": str(error)}
    except Exception as error:
        # Logs contain text chosen by attackers. One strange entry must never
        # stop the parser, so a bug here costs one event and not all of them.
        log.exception("Bug while parsing entry %s", fields["event_id"])
        parsed = {"event_type": "unparsed", "parse_error": f"bug: {error!r}"}

    event = {
        name: _clean(value)
        for name, value in (base | parsed).items()
        if value not in (None, "")
    }
    ids = [fields["event_id"]]
    ids += [f"{fields['event_id']}-{number}" for number in range(2, repeats + 1)]
    return [(event_id, event) for event_id in ids]


# Linux: auth.log

# Both syslog layouts: "Dec 22 10:02:05" and "2026-12-22T10:02:05.123456+00:00".
SYSLOG = re.compile(
    r"(?P<time>[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+) "
    r"\S+ (?P<program>[^\s:\[]+)(?:\[\d+\])?: (?P<message>.*)",
    re.DOTALL,
)
REPEATED = re.compile(r"message repeated (\d+) times: \[ (.*)\]", re.DOTALL)
# The user name is typed by the person connecting and can itself contain
# " from 1.2.3.4 port 22 ssh2". (.*) takes as much as it can, so the address is
# always read from the last match, which sshd wrote.
SSH_LOGIN = re.compile(
    r"(?P<result>Accepted|Failed) (?P<method>\S+) for (?:invalid user )?(?P<user>.*)"
    r" from (?P<ip>\S+) port \d+ ssh2(?:: .*)?",
    re.DOTALL,
)
SUDO = re.compile(
    r" *(?P<user>\S+) : (?:(?P<problem>[^=;]+) ; )?"
    r"(?:TTY=\S+ ; )?PWD=.*? ; USER=(?P<target>\S+) ; (?:.*?; )?COMMAND=(?P<command>.*)",
    re.DOTALL,
)
USER_ADDED = re.compile(r"new user: name=([^,]+),")
GROUP_ADDED = re.compile(r"add '([^']+)' to group '([^']+)'")
GPASSWD_ADDED = re.compile(r"user (\S+) added by (\S+) to group (\S+)")


def parse_linux_auth(raw, collected_at, zone):
    """Return the event's fields, and how many times the message occurred."""
    line = SYSLOG.fullmatch(raw)
    if not line:
        raise Unparsed("not a syslog line")
    message, repeats = line["message"], 1
    if repeated := REPEATED.fullmatch(message):
        # rsyslog folds identical messages into one line. Unfolding them keeps a
        # brute force attack from looking smaller than it was.
        repeats = min(max(int(repeated[1]), 1), MAX_REPEATS)
        message = repeated[2]
    event = {
        "timestamp": _syslog_time(line["time"], collected_at, zone),
        "event_type": "other",
        "program": line["program"],
    }
    return event | _linux_message(line["program"], message), repeats


def _linux_message(program, message):
    # Newer OpenSSH versions log logins as sshd-session.
    if program in ("sshd", "sshd-session"):
        login = SSH_LOGIN.fullmatch(message)
        # A client offers its keys one by one, so a refused key is normal and
        # does not count as a failed login.
        if login and (
            login["result"] == "Accepted"
            or login["method"].startswith(("password", "keyboard-interactive"))
        ):
            accepted = login["result"] == "Accepted"
            return {
                "event_type": "login_success" if accepted else "login_failed",
                "user": login["user"],
                "src_ip": _ip(login["ip"]),
                "auth_method": login["method"],
            }
    elif program == "sudo":
        if sudo := SUDO.fullmatch(message):
            return {
                "event_type": "sudo_failed" if sudo["problem"] else "sudo_command",
                "user": sudo["user"],
                "target_user": sudo["target"],
                "command": sudo["command"],
            }
    elif program in ("useradd", "usermod"):
        if added := USER_ADDED.match(message):
            return {"event_type": "user_created", "target_user": added[1]}
        if added := GROUP_ADDED.fullmatch(message):
            return {
                "event_type": "group_member_added",
                "target_user": added[1],
                "group": added[2],
            }
    elif program == "gpasswd":
        if added := GPASSWD_ADDED.fullmatch(message):
            return {
                "event_type": "group_member_added",
                "user": added[2],
                "target_user": added[1],
                "group": added[3],
            }
    return {}


def _syslog_time(text, collected_at, zone):
    if text[0].isdigit():
        return _iso_time(text, zone)
    # The older layout has no year. Use the latest one that does not put the log
    # in the future. One day of slack allows for clocks and time zones.
    for year in range(collected_at.year + 1, collected_at.year - 2, -1):
        try:
            time = datetime.strptime(f"{year} {text}", "%Y %b %d %H:%M:%S")
        except ValueError:
            continue  # 29 February does not exist in every year.
        time = time.replace(tzinfo=zone)
        if time <= collected_at + timedelta(days=1):
            return _utc(time)
    raise Unparsed(f"impossible date {text!r}")


# Web servers: Nginx and Apache "combined" access logs

QUOTED = r'"((?:[^"\\]|\\.)*)"'
ACCESS = re.compile(
    r"(\S+) \S+ (.+?) \[([^\]]+)\] "
    + QUOTED
    + r" (\d{3}) (\d+|-)(?: "
    + QUOTED
    + " "
    + QUOTED
    + r")?.*",
    re.DOTALL,
)
REQUEST = re.compile(r"([A-Z]+) (.*?)(?: HTTP/[\d.]+)?", re.DOTALL)


def parse_web_access(raw):
    line = ACCESS.fullmatch(raw)
    if not line:
        raise Unparsed("not a combined access log line")
    ip, user, time, request, status, size, referrer, user_agent = line.groups()
    try:
        timestamp = _utc(datetime.strptime(time, "%d/%b/%Y:%H:%M:%S %z"))
    except ValueError as error:
        raise Unparsed(f"impossible date {time!r}") from error

    # Scanners also send requests that are not valid HTTP. Keep those as the URL.
    valid = REQUEST.fullmatch(request)
    method, url = valid.groups() if valid else (None, request)
    return {
        "timestamp": timestamp,
        "event_type": "web_request",
        "src_ip": _ip(ip),
        "user": _present(user),
        "http_method": method,
        "url": url,
        "url_decoded": _decode_url(url),
        "http_status": int(status),
        "response_bytes": 0 if size == "-" else int(size),
        "referrer": _present(referrer),
        "user_agent": _present(user_agent),
    }


def _decode_url(url):
    """Undo URL encoding, so rules can look for "../" and not every spelling of it."""
    text = url.replace("+", " ")
    # Attackers also encode twice to get past filters.
    for _ in range(3):
        decoded = unquote(text)
        if decoded == text:
            break
        text = decoded
    return text


# Windows: security events

WINDOWS_TYPES = {
    4624: "login_success",
    4625: "login_failed",
    4720: "user_created",
    4728: "group_member_added",  # Global group
    4732: "group_member_added",  # Local group, such as Administrators
    4756: "group_member_added",  # Universal group
}


def parse_windows_event(raw):
    try:
        event = json.loads(raw)["Event"]
        system = event["System"]
        code = system["EventID"]
        # Some programs add attributes, which moves the number one level down.
        code = int(code["#text"] if isinstance(code, dict) else code)
        time = system["TimeCreated"]["#attributes"]["SystemTime"]
    except (ValueError, KeyError, TypeError, RecursionError) as error:
        raise Unparsed("not a Windows event in evtx_dump JSON layout") from error

    data = event.get("EventData")
    data = data if isinstance(data, dict) else {}

    def get(name):
        value = data.get(name)
        return _present(str(value)) if isinstance(value, (str, int)) else None

    parsed = {
        "timestamp": _iso_time(time, timezone.utc),
        "event_type": WINDOWS_TYPES.get(code, "other"),
        "windows_event_id": code,
        "src_ip": _ip(get("IpAddress") or get("SourceAddress")),
    }
    subject, target = get("SubjectUserName"), get("TargetUserName")
    if parsed["event_type"] in ("login_success", "login_failed"):
        parsed |= {"user": target, "logon_type": get("LogonType")}
    elif parsed["event_type"] == "user_created":
        parsed |= {"user": subject, "target_user": target}
    elif parsed["event_type"] == "group_member_added":
        parsed |= {
            "user": subject,
            # Local groups often record only the new member's ID, not the name.
            "target_user": get("MemberName") or get("MemberSid"),
            "group": target,
            # The name is translated on non-English Windows. The ID never is.
            "group_sid": get("TargetSid"),
        }
    else:
        parsed["user"] = subject or target
    return parsed


# Shared helpers


def _present(value):
    """Logs write "-" for an empty field."""
    return None if value in (None, "", "-") else value


def _ip(text):
    """Return a valid IP address in its standard form, or None."""
    try:
        address = ipaddress.ip_address((text or "").partition("%")[0])
    except ValueError:
        return None
    # ::ffff:203.0.113.5 is an IPv4 address seen through an IPv6 socket.
    return str(getattr(address, "ipv4_mapped", None) or address)


def _iso_time(text, zone):
    try:
        time = datetime.fromisoformat(text)
        return _utc(time if time.tzinfo else time.replace(tzinfo=zone))
    except (TypeError, ValueError, OverflowError) as error:
        raise Unparsed(f"impossible date {text!r}") from error


def _utc(time):
    return time.astimezone(timezone.utc).isoformat()


def _clean(value):
    """Replace half characters, which JSON allows but OpenSearch rejects."""
    if isinstance(value, str):
        return value.encode("utf-8", "replace").decode("utf-8")
    return value
