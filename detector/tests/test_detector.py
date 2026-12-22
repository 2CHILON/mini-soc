import dataclasses

import pytest
from opensearchpy.exceptions import ConnectionError

import detector as detector_module
from detector import Detector, find_bursts
from rules import RuleError


def failed(clock, ip="203.0.113.4"):
    return f"Dec 22 {clock} linux-01 sshd[1]: Failed password for root from {ip} port 2 ssh2"


def failures(minute, count, ip="203.0.113.4"):
    return [failed(f"10:{minute:02}:{second:02}", ip) for second in range(count)]


def alerts(detector, title=None):
    return [a for a in detector.list_alerts()[1] if title in (None, a["title"])]


# Finding bursts


@pytest.mark.parametrize(
    ("times", "expected"),
    [
        ([], []),
        ([1, 2], []),
        ([1, 5, 11], [(1, 11)]),  # Exactly one window long
        ([1, 5, 12], []),
        ([12, 1, 9, 8], [(1, 12)]),  # Not in order
        ([1, 2, 3, 13, 14, 15], [(1, 15)]),  # One window of quiet: the same attack
        ([1, 2, 3, 14, 15, 16], [(1, 3), (14, 16)]),
    ],
)
def test_find_bursts(times, expected):
    assert find_bursts(times, threshold=3, window=10) == expected


# From stored events to alerts


def test_samples_make_the_expected_alerts(detector, add, samples):
    for source_type, logs in samples.items():
        add(source_type, *logs)
    detector.step()
    found = sorted(
        (a["title"], (a["src_ip"] or a["target_user"])[0], a["event_count"])
        for a in alerts(detector)
    )
    assert found == [
        ("Path Traversal in URL", "203.0.113.77", 2),
        ("SQL Injection in URL", "203.0.113.77", 2),
        ("SSH Brute Force", "203.0.113.45", 12),
        ("User Account Created", "helpdesk2", 1),
        ("User Account Created", "support2", 1),
        ("User Added to Admin Group", "S-1-5-21-1004336348-1177238915-682003330-1105", 1),
        ("User Added to Admin Group", "support2", 1),
        ("Web Scanner User Agent", "203.0.113.77", 1),
        ("Web Scanner User Agent", "203.0.113.90", 2),
    ]


def test_alert_contents(detector, add):
    add("linux_auth", *failures(0, 11))
    detector.step()
    [alert] = alerts(detector)
    assert alert.pop("created_at") and alert.pop("group_key") and alert.pop("rule_id")
    assert alert == {
        "title": "SSH Brute Force",
        "description": "More than 10 failed SSH logins from one IP address within 5 minutes.",
        "level": "high",
        "mitre_tactics": ["Credential Access"],
        "mitre_techniques": ["T1110.001"],
        "first_seen": "2026-12-22T10:00:00+00:00",
        "last_seen": "2026-12-22T10:00:10+00:00",
        "event_count": 11,
        "event_ids": [f"id-{number}" for number in range(1, 11)],
        "host": ["test-host"],
        "src_ip": ["203.0.113.4"],
        "user": ["root"],
        "target_user": [],
    }


def test_ten_failures_are_not_enough(detector, add):
    add("linux_auth", *failures(0, 10))
    detector.step()
    assert alerts(detector) == []


def test_failures_from_different_addresses_are_counted_apart(detector, add):
    add("linux_auth", *failures(0, 6, "203.0.113.4"), *failures(0, 6, "203.0.113.5"))
    detector.step()
    assert alerts(detector) == []


def test_slow_failures_are_not_an_attack(detector, add):
    add("linux_auth", *[failed(f"{10 + n // 60}:{n % 60:02}:00") for n in range(0, 100, 5)])
    detector.step()
    assert alerts(detector) == []


def test_attack_that_arrives_in_parts_is_one_alert(detector, add):
    add("linux_auth", *failures(0, 6))
    detector.step()
    assert alerts(detector) == []
    for minute, total in ((3, 12), (6, 18)):
        add("linux_auth", *failures(minute, 6))
        detector.step()
        [alert] = alerts(detector)
        assert alert["event_count"] == total
        assert alert["first_seen"] == "2026-12-22T10:00:00+00:00"


def test_logs_that_arrive_late_are_still_checked(detector, add):
    add("linux_auth", *failures(30, 1))
    detector.step()
    add("linux_auth", *failures(0, 11))
    detector.step()
    assert len(alerts(detector)) == 1


def test_later_attack_is_a_new_alert(detector, add):
    add("linux_auth", *failures(0, 11), *failures(20, 11))
    detector.step()
    assert [alert["event_count"] for alert in alerts(detector)] == [11, 11]


def test_many_events_are_read_in_pages(detector, add, monkeypatch):
    monkeypatch.setattr(detector_module, "PAGE", 4)
    add("linux_auth", *failures(0, 30))
    detector.step()
    assert [alert["event_count"] for alert in alerts(detector)] == [30]


def test_nothing_is_lost_or_repeated_when_saving_fails(detector, add, monkeypatch):
    add("linux_auth", *failures(0, 11))
    detector.prepared = detector.prepare()
    index = detector.client.index

    def fail(**_):
        raise ConnectionError("N/A", "connection lost", None)

    monkeypatch.setattr(detector.client, "index", fail)
    with pytest.raises(ConnectionError):
        detector.step()
    monkeypatch.setattr(detector.client, "index", index)
    detector.step()
    assert [alert["event_count"] for alert in alerts(detector)] == [11]


def test_old_events_are_checked_once(detector, add, monkeypatch):
    add("linux_auth", *failures(0, 11))
    detector.step()
    monkeypatch.setattr(detector, "_check_group", lambda *_: pytest.fail("checked again"))
    detector.step()


def test_changed_rule_checks_old_events_again(detector, add, client, rules):
    add("linux_auth", *failures(0, 5))
    detector.step()
    assert alerts(detector) == []
    stricter = [dataclasses.replace(r, threshold=5) if r.counts else r for r in rules]
    detector.rules = stricter
    detector.step()
    assert len(alerts(detector)) == 1


def test_update_keeps_fields_added_by_others(detector, add, client):
    add("linux_auth", *failures(0, 11))
    detector.step()
    body = {"properties": {"status": {"type": "keyword"}}}
    client.indices.put_mapping(index=detector.alerts, body=body)
    client.update_by_query(
        index=detector.alerts,
        body={"script": {"source": "ctx._source.status = 'closed'"}},
        params={"refresh": "true"},
    )
    add("linux_auth", *failures(1, 1))
    detector.step()
    [alert] = alerts(detector)
    assert (alert["status"], alert["event_count"]) == ("closed", 12)


def test_very_long_name_does_not_stop_detection(detector, add):
    add("linux_auth", f"Dec 22 10:00:00 h useradd[1]: new user: name={'a' * 5000}, UID=1")
    detector.step()
    [alert] = alerts(detector)
    assert (alert["event_count"], alert["target_user"]) == (1, [])


def test_one_bad_rule_does_not_stop_the_others(detector, add):
    broken = dataclasses.replace(detector.rules[0], id="broken", query="host:[")
    detector.rules = [broken, *detector.rules]
    add("linux_auth", *failures(0, 11))
    detector.step()
    assert len(alerts(detector)) == 1


def test_misspelled_field_is_reported(detector, rules):
    detector.rules = [dataclasses.replace(rules[0], fields=frozenset({"scr_ip"}))]
    with pytest.raises(RuleError, match="scr_ip"):
        detector.step()


def test_waits_until_the_parser_has_started(client, rules):
    detector = Detector(client, rules, "test-d-events", "test-d-alerts", "test-d-state")
    detector.step()
    assert not detector.prepared
    assert detector.list_alerts() == (0, [])
