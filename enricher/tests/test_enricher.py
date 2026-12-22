from datetime import datetime, timedelta, timezone

import pytest
from conftest import ALERTS
from opensearchpy.exceptions import ConnectionError

import enricher as enricher_module


def scan(ip="9.1.0.1", minute=0):
    return (
        f'{ip} - - [22/Dec/2026:10:{minute:02}:00 +0000] "GET / HTTP/1.1" 200 1 "-" "sqlmap/1.8"'
    )


class FakeIntel:
    index = "test-e-intel"

    def __init__(self, *answers):
        self.answers = list(answers)

    def check(self, ip):
        return self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]


def test_samples_from_logs_to_email(add, detector, enricher, alerts, mailer, samples):
    add("linux_auth", *(samples / "auth.log").read_text().splitlines())
    add("web_access", *(samples / "access.log").read_text().splitlines())
    detector.step()
    enricher.step()
    found = {alert["title"]: alert for alert in alerts()}
    assert {"Impossible Travel", "Login From New Country"} < set(found)
    travel = found["Impossible Travel"]
    assert travel["user"] == ["deploy"]
    assert [(s["country"], s["demo"]) for s in travel["sources"]] == [
        ("Brazil", True),
        ("Kenya", True),
    ]
    assert found["SSH Brute Force"]["sources"][0]["city"] == "Amsterdam"
    assert found["User Account Created"]["sources"] == []
    [(subject, text)] = mailer.sent
    assert subject.startswith("[MiniSOC] High: ")
    assert "Sao Paulo, Brazil (demo)" in text
    assert "User Account Created" not in text  # Low alerts are not emailed.


def test_each_alert_is_sent_once(add, detector, enricher, mailer):
    add("web_access", scan())
    detector.step()
    enricher.step()
    add("web_access", scan(minute=5))  # Extends the same alert
    detector.step()
    enricher.step()
    assert len(mailer.sent) == 1
    add("web_access", scan("9.2.0.1"))
    detector.step()
    enricher.step()
    assert len(mailer.sent) == 2


def test_alerts_are_kept_until_email_works(add, detector, enricher, alerts, mailer):
    add("web_access", scan())
    detector.step()
    mailer.ready = False
    enricher.step()
    mailer.ready, mailer.works = True, False
    enricher.step()
    assert "notified_at" not in alerts()[0]
    mailer.works = True
    enricher.step()
    assert len(mailer.sent) == 1
    assert alerts()[0]["notified_at"]


def test_detector_keeps_what_was_added(add, detector, enricher, alerts):
    enricher.intel = FakeIntel(({"abuse_score": 90, "abuse_reports": 3}, False))
    add("web_access", scan())
    detector.step()
    enricher.step()
    add("web_access", scan(minute=5))
    detector.step()
    [alert] = alerts()
    assert (alert["event_count"], alert["sources"][0]["abuse_score"]) == (2, 90)
    assert alert["sources"][0]["city"] == "Paris"


def test_alert_waits_briefly_for_a_busy_service(add, detector, enricher, alerts, mailer):
    enricher.intel = FakeIntel(({}, True), ({"vt_malicious": 1, "vt_engines": 90}, False))
    add("web_access", scan())
    detector.step()
    enricher.step()
    assert mailer.sent == []
    enricher.step()
    assert alerts()[0]["sources"][0]["vt_malicious"] == 1
    assert len(mailer.sent) == 1


def test_alert_does_not_wait_for_long(add, detector, enricher, mailer, monkeypatch):
    enricher.intel = FakeIntel(({}, True))
    add("web_access", scan())
    detector.step()

    class Later(datetime):
        @classmethod
        def now(cls, zone):
            return datetime.now(timezone.utc) + timedelta(minutes=3)

    monkeypatch.setattr(enricher_module, "datetime", Later)
    enricher.step()
    assert len(mailer.sent) == 1


def test_email_is_repeated_when_it_could_not_be_marked(
    add, detector, enricher, mailer, monkeypatch
):
    add("web_access", scan())
    detector.step()

    def fail(*_, **__):
        raise ConnectionError("N/A", "connection lost", None)

    with monkeypatch.context() as patch:
        patch.setattr(enricher_module.helpers, "bulk", fail)
        with pytest.raises(ConnectionError):
            enricher.step()
    enricher.step()
    enricher.step()
    assert len(mailer.sent) == 2


def test_waits_until_the_detector_has_started(enricher, client):
    assert enricher.step() is False
    assert not enricher.prepared
    assert not client.indices.exists(index=ALERTS)
