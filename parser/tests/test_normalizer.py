import json
from collections import Counter
from zoneinfo import ZoneInfo

import pytest

import normalizer
from normalizer import to_events

SSHD = "Dec 22 10:00:00 linux-01 sshd[1]: "


def parse(fields, **options):
    [(_, event)] = to_events(fields, **options)
    return event


def includes(event, expected):
    return {name: event.get(name) for name in expected} == expected


def test_samples_get_the_right_types(raw_samples, entry):
    types = Counter(
        parse(entry(raw, kind))["event_type"]
        for kind, logs in raw_samples.items()
        for raw in logs
    )
    assert types == {
        "login_failed": 13,
        "login_success": 3,
        "web_request": 10,
        "user_created": 2,
        "group_member_added": 2,
        "sudo_command": 1,
        "other": 1,
    }


# Linux


@pytest.mark.parametrize(
    ("message", "expected"),
    [
        (
            "sshd[1]: Failed password for root from 203.0.113.4 port 22 ssh2",
            {
                "event_type": "login_failed",
                "user": "root",
                "src_ip": "203.0.113.4",
                "auth_method": "password",
            },
        ),
        (
            "sshd-session[1]: Failed password for invalid user bob from ::1 port 22 ssh2",
            {"event_type": "login_failed", "user": "bob", "src_ip": "::1"},
        ),
        (
            "sshd[1]: Accepted publickey for ann from 203.0.113.4 port 2 ssh2: RSA SHA256:x",
            {"event_type": "login_success", "user": "ann", "auth_method": "publickey"},
        ),
        (
            "sshd[1]: Failed publickey for ann from 203.0.113.4 port 2 ssh2: RSA SHA256:x",
            {"event_type": "other", "user": None},
        ),
        (
            "sudo:  ann : TTY=pts/1 ; PWD=/ ; USER=root ; COMMAND=/bin/sh -c a ; b",
            {
                "event_type": "sudo_command",
                "user": "ann",
                "target_user": "root",
                "command": "/bin/sh -c a ; b",
            },
        ),
        (
            "sudo: ann : 3 incorrect password attempts ; TTY=pts/1 ; PWD=/ ; "
            "USER=root ; COMMAND=/bin/ls",
            {"event_type": "sudo_failed", "user": "ann", "command": "/bin/ls"},
        ),
        (
            "useradd[1]: new user: name=eve, UID=1002, GID=1002",
            {"event_type": "user_created", "target_user": "eve"},
        ),
        (
            "usermod[1]: add 'eve' to group 'sudo'",
            {"event_type": "group_member_added", "target_user": "eve", "group": "sudo"},
        ),
        # The same change is logged a second time for the password file.
        ("usermod[1]: add 'eve' to shadow group 'sudo'", {"event_type": "other"}),
        (
            "gpasswd[1]: user eve added by root to group sudo",
            {
                "event_type": "group_member_added",
                "user": "root",
                "target_user": "eve",
                "group": "sudo",
            },
        ),
        ("cron[1]: job started", {"event_type": "other", "program": "cron"}),
    ],
)
def test_linux_messages(entry, message, expected):
    event = parse(entry(f"Dec 22 10:00:00 linux-01 {message}"))
    assert includes(event, expected)
    assert event["timestamp"] == "2026-12-22T10:00:00+00:00"


def test_attacker_cannot_fake_the_address_with_a_user_name(entry):
    name = "x from 192.0.2.1 port 1 ssh2"
    raw = f"{SSHD}Failed password for invalid user {name} from 203.0.113.4 port 9 ssh2"
    assert includes(parse(entry(raw)), {"src_ip": "203.0.113.4", "user": name})


def test_repeated_message_becomes_several_events(entry):
    message = "Failed password for root from 203.0.113.4 port 22 ssh2"
    result = to_events(entry(f"{SSHD}message repeated 3 times: [ {message}]"))
    assert [event_id for event_id, _ in result] == ["id-1", "id-1-2", "id-1-3"]
    assert all(event["event_type"] == "login_failed" for _, event in result)


def test_huge_repeat_count_is_limited(entry):
    raw = f"{SSHD}message repeated 999999999 times: [ x]"
    assert len(to_events(entry(raw))) == normalizer.MAX_REPEATS


@pytest.mark.parametrize(
    ("time", "collected_at", "expected"),
    [
        ("Dec 31 23:59:59", "2027-01-01T00:00:05+00:00", "2026-12-31T23:59:59+00:00"),
        ("Jan  1 00:00:05", "2027-01-01T00:00:06+00:00", "2027-01-01T00:00:05+00:00"),
        ("Jan  1 01:00:00", "2026-12-31T22:00:01+00:00", "2027-01-01T01:00:00+00:00"),
        ("Feb 29 10:00:00", "2029-01-05T00:00:00+00:00", "2028-02-29T10:00:00+00:00"),
        (
            "2026-12-22T13:00:00.123456+03:00",
            "2026-12-22T12:00:00+00:00",
            "2026-12-22T10:00:00.123456+00:00",
        ),
    ],
)
def test_linux_times(entry, time, collected_at, expected):
    raw = f"{time} linux-01 cron[1]: x"
    assert parse(entry(raw, collected_at=collected_at))["timestamp"] == expected


def test_linux_time_zone_setting(entry):
    event = parse(entry(f"{SSHD}x"), syslog_zone=ZoneInfo("Africa/Nairobi"))
    assert event["timestamp"] == "2026-12-22T07:00:00+00:00"


# Web


def web(request, ip="203.0.113.4", rest='404 153 "-" "curl/8"'):
    return f'{ip} - - [22/Dec/2026:13:00:00 +0300] "{request}" {rest}'


def test_web_request(entry):
    event = parse(entry(web("GET /a?b=%2e%2e%2Fc HTTP/1.1"), "web_access"))
    assert includes(
        event,
        {
            "timestamp": "2026-12-22T10:00:00+00:00",
            "event_type": "web_request",
            "src_ip": "203.0.113.4",
            "http_method": "GET",
            "url": "/a?b=%2e%2e%2Fc",
            "url_decoded": "/a?b=../c",
            "http_status": 404,
            "response_bytes": 153,
            "user_agent": "curl/8",
        },
    )
    assert "referrer" not in event and "user" not in event


@pytest.mark.parametrize(
    ("url", "decoded"),
    [
        ("/?q=1+UNION+SELECT", "/?q=1 UNION SELECT"),
        ("/%252e%252e%252fetc", "/../etc"),
        ("/%ff%zz", "/\ufffd%zz"),
    ],
)
def test_urls_are_decoded(entry, url, decoded):
    event = parse(entry(web(f"GET {url} HTTP/1.1"), "web_access"))
    assert event["url_decoded"] == decoded


@pytest.mark.parametrize("request_line", [r"\x16\x03\x01", "-", "", r"GET /\" HTTP/1.1"])
def test_strange_web_requests_are_kept(entry, request_line):
    event = parse(entry(web(request_line), "web_access"))
    assert includes(event, {"event_type": "web_request", "http_status": 404})


def test_web_log_without_browser_details(entry):
    event = parse(entry(web("GET / HTTP/1.1", rest="200 -"), "web_access"))
    assert includes(event, {"http_status": 200, "response_bytes": 0})


@pytest.mark.parametrize(
    ("ip", "expected"),
    [("::ffff:203.0.113.4", "203.0.113.4"), ("2001:DB8::1", "2001:db8::1"), ("pc", None)],
)
def test_addresses(entry, ip, expected):
    event = parse(entry(web("GET / HTTP/1.1", ip=ip), "web_access"))
    assert event.get("src_ip") == expected


# Windows


def windows(code, **data):
    return json.dumps(
        {
            "Event": {
                "System": {
                    "EventID": code,
                    "TimeCreated": {
                        "#attributes": {"SystemTime": "2026-12-22T10:00:00.1234567Z"}
                    },
                },
                "EventData": data or None,
            }
        }
    )


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (
            windows(4625, TargetUserName="ann", IpAddress="203.0.113.4", LogonType=3),
            {
                "timestamp": "2026-12-22T10:00:00.123456+00:00",
                "event_type": "login_failed",
                "user": "ann",
                "src_ip": "203.0.113.4",
                "logon_type": "3",
                "windows_event_id": 4625,
            },
        ),
        (
            windows(4624, TargetUserName="ann", IpAddress="-"),
            {"event_type": "login_success", "src_ip": None},
        ),
        (
            windows(4720, SubjectUserName="ann", TargetUserName="eve"),
            {"event_type": "user_created", "user": "ann", "target_user": "eve"},
        ),
        (
            windows(
                4732,
                SubjectUserName="ann",
                MemberName="-",
                MemberSid="S-1-5-21-1",
                TargetUserName="Administrators",
                TargetSid="S-1-5-32-544",
            ),
            {
                "event_type": "group_member_added",
                "user": "ann",
                "target_user": "S-1-5-21-1",
                "group": "Administrators",
                "group_sid": "S-1-5-32-544",
            },
        ),
        (
            windows({"#text": 1000, "#attributes": {"Qualifiers": 0}}),
            {"event_type": "other", "windows_event_id": 1000},
        ),
    ],
)
def test_windows_events(entry, raw, expected):
    assert includes(parse(entry(raw, "windows_event")), expected)


# Logs that cannot be understood


@pytest.mark.parametrize(
    ("source_type", "raw"),
    [
        ("linux_auth", "my test line"),
        ("linux_auth", "Feb 31 10:00:00 linux-01 cron[1]: x"),
        ("web_access", "my test line"),
        ("web_access", web("GET / HTTP/1.1").replace("Dec", "Foo")),
        ("windows_event", "not json"),
        ("windows_event", "[]"),
        ("windows_event", '{"Event": {"System": null}}'),
        ("new_type", "x"),
    ],
)
def test_unreadable_logs_are_kept(entry, source_type, raw):
    event = parse(entry(raw, source_type))
    assert event["event_type"] == "unparsed"
    assert event["parse_error"]
    assert event["raw"] == raw
    assert event["timestamp"] == "2026-12-22T12:00:00+00:00"


def test_a_bug_costs_one_event_only(entry, monkeypatch):
    monkeypatch.setattr(normalizer, "parse_web_access", lambda raw: 1 / 0)
    event = parse(entry("x", "web_access"))
    assert event["event_type"] == "unparsed"
    assert "ZeroDivisionError" in event["parse_error"]
