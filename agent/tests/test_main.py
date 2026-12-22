import logging
import threading
from collections import Counter

import pytest
from redis.exceptions import AuthenticationError, ConnectionError

import main
from main import Agent, ConfigError, load_sources
from shipper import STREAM, Shipper


def source(kind, path):
    return {"type": kind, "host": "test-host", "path": str(path)}


def test_all_samples_reach_redis_once(redis, samples):
    sources = [
        source("linux_auth", samples / "auth.log"),
        source("web_access", samples / "access.log"),
        source("windows_event", samples / "*.json"),
        source("windows_event", samples / "*.evtx"),
    ]
    assert Agent(sources, Shipper(redis)).poll() == 39
    # A new agent stands for a restart: it must not send anything again.
    assert Agent(sources, Shipper(redis)).poll() == 0

    entries = [fields for _, fields in redis.xrange(STREAM)]
    assert Counter(entry["source_type"] for entry in entries) == {
        "linux_auth": 18,
        "web_access": 10,
        "windows_event": 11,
    }
    assert len({entry["event_id"] for entry in entries}) == 39


def test_bad_file_does_not_stop_others_and_is_logged_once(redis, tmp_path, caplog):
    (tmp_path / "a.json").write_text("not json")
    (tmp_path / "b.log").write_text("good\n")
    agent = Agent(
        [
            source("windows_event", tmp_path / "a.json"),
            source("linux_auth", tmp_path / "b.log"),
        ],
        Shipper(redis),
    )
    with caplog.at_level(logging.WARNING):
        assert agent.poll() == 1
        agent.poll()
    assert len(caplog.records) == 1


class FailingAgent:
    def __init__(self, errors, stop):
        self.errors = errors
        self.stop = stop
        self.polls = 0

    def poll(self):
        self.polls += 1
        if self.errors:
            raise self.errors.pop(0)
        self.stop.set()


def test_run_keeps_going_when_redis_is_down(monkeypatch):
    monkeypatch.setattr(main, "MAX_WAIT_SECONDS", 0)
    stop = threading.Event()
    agent = FailingAgent([ConnectionError(), ConnectionError()], stop)
    main.run(agent, stop)
    assert agent.polls == 3


def test_run_stops_on_a_wrong_password():
    stop = threading.Event()
    with pytest.raises(AuthenticationError):
        main.run(FailingAgent([AuthenticationError()], stop), stop)


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ("", "no \\[\\[source\\]\\]"),
        ("not toml", "Cannot read"),
        ('[[source]]\ntype = "web_access"\npath = "/x"', "needs a host"),
        ('[[source]]\ntype = "x"\nhost = "h"\npath = "/x"', "unknown type"),
    ],
)
def test_bad_config_is_explained(tmp_path, content, message):
    path = tmp_path / "sources.toml"
    path.write_text(content)
    with pytest.raises(ConfigError, match=message):
        load_sources(path)
