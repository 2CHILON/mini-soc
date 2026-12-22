import threading

import pytest
from opensearchpy.exceptions import AuthenticationException, ConnectionError

import main


class FakeDetector:
    def __init__(self, errors, stop):
        self.errors = errors
        self.stop = stop
        self.steps = 0

    def step(self):
        self.steps += 1
        if self.errors:
            raise self.errors.pop(0)
        self.stop.set()


def test_run_keeps_going_when_opensearch_is_down(monkeypatch):
    monkeypatch.setattr(main, "CHECK_SECONDS", 0)
    stop = threading.Event()
    detector = FakeDetector([ConnectionError("N/A", "down", None)] * 2, stop)
    main.run(detector, stop)
    assert detector.steps == 3


def test_run_stops_on_a_wrong_password():
    stop = threading.Event()
    with pytest.raises(AuthenticationException):
        main.run(FakeDetector([AuthenticationException(401, "")], stop), stop)


def test_printed_alerts_cannot_control_the_terminal(capsys):
    class OneAlert:
        def list_alerts(self):
            alert = {
                "first_seen": "2026-12-22T10:00:00+00:00",
                "level": "low",
                "title": "User Account Created",
                "mitre_techniques": ["T1136"],
                "event_count": 1,
                "src_ip": [],
                "target_user": ["eve\x1b[2J\nfake line"],
            }
            return 1, [alert]

    main.print_alerts(OneAlert())
    output = capsys.readouterr().out
    assert "\x1b" not in output
    assert len(output.splitlines()) == 2
