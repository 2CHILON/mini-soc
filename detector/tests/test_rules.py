import json

import pytest

from rules import RuleError, load_rules

SINGLE = """
title: Test
id: 00000000-0000-4000-8000-000000000001
description: x
level: low
tags: [attack.persistence, attack.t1136]
logsource: {category: test}
detection:
  selection: {event_type: x}
  condition: selection
"""


def test_every_rule_has_what_an_alert_needs(rules):
    assert {rule.title: rule.techniques for rule in rules} == {
        "SSH Brute Force": ("T1110.001",),
        "SQL Injection in URL": ("T1190",),
        "Path Traversal in URL": ("T1190",),
        "Web Scanner User Agent": ("T1595.002",),
        "User Account Created": ("T1136",),
        "User Added to Admin Group": ("T1098.007",),
    }


def test_brute_force_numbers_come_from_the_rule(rules):
    [rule] = [rule for rule in rules if rule.counts]
    assert (rule.threshold, rule.window, rule.group_by) == (11, 300, ("src_ip",))


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ("attack.t1136", "attack.stealth", "MITRE"),
        ("level: low", "", "level"),
        ("{event_type: x}", "[just a word]", "field name"),
        ("condition: selection", "condition: missing", "missing"),
        ("title: Test", "title: [", "while parsing"),
    ],
)
def test_mistakes_are_reported(tmp_path, old, new, message):
    (tmp_path / "rule.yml").write_text(SINGLE.replace(old, new))
    with pytest.raises(RuleError, match=message):
        load_rules(tmp_path)


def test_same_id_twice_is_reported(tmp_path):
    (tmp_path / "a.yml").write_text(SINGLE)
    (tmp_path / "b.yml").write_text(SINGLE.replace("title: Test", "title: Other"))
    with pytest.raises(RuleError, match="same id"):
        load_rules(tmp_path)


def test_empty_folder_is_reported(tmp_path):
    with pytest.raises(RuleError, match="no rules"):
        load_rules(tmp_path)


# Each rule against real log lines. {rule title: [(source type, log, should it match)]}


def web(url="/", agent="Mozilla/5.0"):
    log = f'203.0.113.4 - - [22/Dec/2026:10:00:00 +0000] "GET {url} HTTP/1.1" 200 1 "-" "{agent}"'
    return "web_access", log


def linux(message):
    return "linux_auth", f"Dec 22 10:00:00 linux-01 {message}"


def windows_group(sid):
    event = {
        "System": {
            "EventID": 4728,
            "TimeCreated": {"#attributes": {"SystemTime": "2026-12-22T10:00:00Z"}},
        },
        "EventData": {"MemberSid": "S-1-5-21-1-2-3-1105", "TargetSid": sid},
    }
    return "windows_event", json.dumps({"Event": event})


CASES = [
    ("SQL Injection in URL", web("/?id=1%27%20oR%20%271%27=%271"), True),
    ("SQL Injection in URL", web("/?id=1+UnIoN+SeLeCt+1"), True),
    ("SQL Injection in URL", web("/?id=1%2527%2520or%25201=1"), True),
    ("SQL Injection in URL", web("/?id=1;WAITFOR+DELAY+'0:0:5'"), True),
    ("SQL Injection in URL", web("/?q=student+union+selection"), False),
    ("SQL Injection in URL", web("/?q=black+or+white"), False),
    ("Path Traversal in URL", web("/?f=..%2f..%2fx"), True),
    ("Path Traversal in URL", web("/?f=..%5c..%5cx"), True),
    ("Path Traversal in URL", web("/?f=/etc/passwd"), True),
    ("Path Traversal in URL", web("/docs/v1..v2"), False),
    ("Web Scanner User Agent", web(agent="Mozilla/5.00 (Nikto/2.5.0)"), True),
    ("Web Scanner User Agent", web(agent="SQLMAP/1.8"), True),
    ("Web Scanner User Agent", web("/nikto"), False),
    ("User Account Created", linux("useradd[1]: new user: name=eve, UID=1"), True),
    ("User Added to Admin Group", linux("usermod[1]: add 'eve' to group 'sudo'"), True),
    ("User Added to Admin Group", linux("usermod[1]: add 'eve' to group 'games'"), False),
    ("User Added to Admin Group", windows_group("S-1-5-32-544"), True),
    ("User Added to Admin Group", windows_group("S-1-5-21-1-2-3-512"), True),
    ("User Added to Admin Group", windows_group("S-1-5-21-1-2-3-513"), False),
]


@pytest.mark.parametrize(("title", "log", "expected"), CASES)
def test_rule_matches(detector, add, title, log, expected):
    add(*log)
    detector.step()
    titles = [alert["title"] for alert in detector.list_alerts()[1]]
    assert titles == ([title] if expected else [])
