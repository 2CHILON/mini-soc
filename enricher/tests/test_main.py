import threading

import pytest
from opensearchpy.exceptions import AuthenticationException, ConnectionError

import main


class FakeEnricher:
    def __init__(self, results, stop):
        self.results = results
        self.stop = stop
        self.steps = 0

    def step(self):
        self.steps += 1
        if not self.results:
            self.stop.set()
            return False
        result = self.results.pop(0)
        if isinstance(result, Exception):
            raise result
        return result


def test_run_keeps_going_when_opensearch_is_down(monkeypatch):
    monkeypatch.setattr(main, "CHECK_SECONDS", 0)
    stop = threading.Event()
    enricher = FakeEnricher([ConnectionError("N/A", "down", None)] * 2, stop)
    main.run(enricher, stop)
    assert enricher.steps == 3


def test_run_does_not_wait_when_there_is_more(monkeypatch):
    stop = threading.Event()
    monkeypatch.setattr(stop, "wait", lambda _: None if stop.is_set() else pytest.fail("waited"))
    enricher = FakeEnricher([True, True], stop)
    main.run(enricher, stop)
    assert enricher.steps == 3


def test_run_stops_on_a_wrong_password():
    stop = threading.Event()
    with pytest.raises(AuthenticationException):
        main.run(FakeEnricher([AuthenticationException(401, "")], stop), stop)


def test_only_services_with_a_key_are_used(monkeypatch):
    monkeypatch.setenv("ABUSEIPDB_API_KEY", " key ")
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "")
    assert [(s.name, s.key) for s in main.make_services()] == [("AbuseIPDB", "key")]


def test_look_up_without_any_keys(locator, capsys):
    main.look_up("9.1.0.1", locator, [])
    main.look_up("10.0.0.1", locator, [])
    output = capsys.readouterr().out
    assert "Location: Paris, France" in output
    assert "no keys set" in output
    assert "not a public address" in output
    with pytest.raises(SystemExit, match="not an IP address"):
        main.look_up("nonsense", locator, [])
