from collections import Counter
from ipaddress import ip_address, ip_network
from random import Random

import pytest
from conftest import part, read_events

from attack import FAILED_LOGINS, plan
from logins import IMPOSSIBLE_TRAVEL, NEW_COUNTRY
from main import run
from rules import load_rules

RESERVED = [ip_network(f"{net}.0/24") for net in ("192.0.2", "198.51.100", "203.0.113")]


@pytest.fixture
def attack(tmp_path):
    """Write the logs of an attack to a new folder. Returns the folder and the steps."""

    def attack(seed):
        folder = tmp_path / f"logs-{seed}"
        folder.mkdir()
        steps = plan(Random(seed))
        run(steps, folder, lambda _: None)
        return folder, steps

    return attack


def expected(steps):
    return Counter(title for step in steps for title, _ in step.alerts)


def test_every_expected_alert_appears_and_no_other(attack, find_alerts):
    folder, steps = attack(1)
    alerts = find_alerts(folder)
    assert Counter(alert["title"] for alert in alerts) == expected(steps)

    techniques = {title: technique for step in steps for title, technique in step.alerts}
    for alert in alerts:
        assert alert["mitre_techniques"] == [techniques[alert["title"]]]
        for source in alert["sources"]:
            assert source["demo"]


def test_every_rule_is_part_of_the_attack():
    rules = {rule.title for rule in load_rules(part("detector") / "rules")}
    rules |= {NEW_COUNTRY["title"], IMPOSSIBLE_TRAVEL["title"]}
    assert set(expected(plan(Random(1)))) == rules


def test_second_attack_makes_new_alerts(attack, find_alerts):
    first, steps = attack(1)
    second, _ = attack(2)
    find_alerts(first)
    alerts = find_alerts(second)
    assert len(alerts) == 2 * expected(steps).total()


def test_logs_are_understood_and_use_only_reserved_addresses(attack):
    for seed in range(20):
        folder, _ = attack(seed)
        events = [event for _, event in read_events(folder)]
        types = Counter(event["event_type"] for event in events)
        assert types["unparsed"] == 0
        assert types["login_failed"] == FAILED_LOGINS
        for event in events:
            if "src_ip" in event:
                assert any(ip_address(event["src_ip"]) in net for net in RESERVED)
