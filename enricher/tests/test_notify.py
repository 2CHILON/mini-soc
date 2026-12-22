import ssl
import time

import pytest
import trustme
from aiosmtpd.controller import Controller
from aiosmtpd.smtp import AuthResult

from notify import MAX_SHOWN, Mailer, compose


def alert(**fields):
    return {
        "title": "SSH Brute Force",
        "description": "Many failed logins.",
        "level": "high",
        "mitre_tactics": ["Credential Access"],
        "mitre_techniques": ["T1110.001"],
        "first_seen": "2026-12-22T10:02:05+00:00",
        "last_seen": "2026-12-22T10:03:44+00:00",
        "event_count": 12,
        "host": ["linux-01"],
        "user": ["root"],
        "target_user": [],
        "sources": [
            {
                "ip": "9.1.0.1",
                "country": "France",
                "city": "Paris",
                "abuse_score": 100,
                "abuse_reports": 52,
                "vt_malicious": 12,
                "vt_engines": 93,
            }
        ],
    } | fields


class Inbox:
    def __init__(self):
        self.messages = []

    async def handle_DATA(self, server, session, envelope):
        self.messages.append((envelope.rcpt_tos, envelope.content.decode()))
        return "250 OK"


@pytest.fixture
def authority():
    return trustme.CA()


@pytest.fixture
def server(authority):
    """A real mail server that needs encryption and a password."""
    tls = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    authority.issue_cert("127.0.0.1").configure_cert(tls)

    def check(server, session, envelope, mechanism, data):
        good = (data.login, data.password) == (b"me@example.com", b"abcd efgh")
        return AuthResult(success=good, handled=good)

    controller = Controller(
        Inbox(),
        hostname="127.0.0.1",
        port=8025,
        tls_context=tls,
        require_starttls=True,
        auth_required=True,
        authenticator=check,
    )
    controller.start()
    yield controller
    controller.stop()


def make_mailer(authority=None, password="abcd efgh", to="you@example.com"):
    context = ssl.create_default_context()
    if authority:
        authority.configure_trust(context)
    return Mailer("127.0.0.1", 8025, "me@example.com", password, to, context)


def test_email_is_delivered(server, authority):
    mailer = make_mailer(authority)
    assert mailer.send("Hello", "Body é\n")
    [(to, text)] = server.handler.messages
    assert to == ["you@example.com"]
    assert "Subject: Hello" in text
    assert not mailer.ready
    assert mailer.next_at - time.time() == pytest.approx(300, abs=5)


def test_wrong_password(server, authority, caplog):
    mailer = make_mailer(authority, "wrong-secret")
    assert not mailer.send("Hello", "x")
    assert mailer.next_at - time.time() > 3000
    assert "SMTP_PASSWORD" in caplog.text
    assert "wrong-secret" not in caplog.text


def test_password_is_not_sent_to_a_server_with_a_false_certificate(server, caplog):
    assert not make_mailer().send("Hello", "x")
    assert server.handler.messages == []
    assert "SSLCertVerificationError" in caplog.text


def test_unreachable_server():
    assert not make_mailer().send("Hello", "x")


def test_settings():
    mailer = Mailer("smtp.gmail.com", 587, "me@gmail.com", "abcd efgh")
    assert (mailer.password, mailer.to, mailer.ready) == ("abcdefgh", "me@gmail.com", True)
    assert not Mailer("smtp.gmail.com", 587, "me@gmail.com", "").ready


def test_what_an_email_says():
    subject, text = compose([alert(level="medium", title="Other"), alert()])
    assert subject == "[MiniSOC] High: SSH Brute Force and 1 more"
    assert text.startswith(
        """HIGH: SSH Brute Force
Many failed logins.
  When:            2026-12-22 10:02:05 to 2026-12-22 10:03:44 UTC
  Events:          12
  Host:            linux-01
  User:            root
  Source:          9.1.0.1 | Paris, France | AbuseIPDB score 100% from 52 reports"""
        """ | VirusTotal 12 of 93 call it malicious
  MITRE ATT&CK:    T1110.001 (Credential Access)

MEDIUM: Other"""
    )


def test_many_alerts_stay_one_short_email():
    subject, text = compose([alert()] * (MAX_SHOWN + 7))
    assert subject.endswith("and 26 more")
    assert "7 more alerts are not shown." in text


def test_names_from_attackers_cannot_change_the_email():
    _, text = compose([alert(user=["eve\nHIGH: Fake http://evil.example", *"abcdef"])])
    assert "\nHIGH: Fake" not in text
    assert "http://" not in text
    assert "and 2 more" in text
