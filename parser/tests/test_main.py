import threading
from datetime import timezone

import pytest
from opensearchpy.exceptions import AuthenticationException, ConnectionError

import main
from main import FAILED, STREAM, Parser


@pytest.fixture
def parser(redis, store, monkeypatch):
    monkeypatch.setattr(main, "BLOCK_MS", 10)
    return Parser(redis, store, timezone.utc)


def test_samples_go_from_redis_to_opensearch(parser, redis, store, raw_samples, entry):
    logs = [(raw, kind) for kind, raws in raw_samples.items() for raw in raws]
    for number, (raw, kind) in enumerate(logs):
        redis.xadd(STREAM, entry(raw, kind, f"id-{number}"))

    assert parser.step() == len(logs) == 33
    assert parser.step() == 0
    assert redis.xlen(STREAM) == 0

    total, types, attackers = store.summary()
    assert total == 33
    assert types["login_failed"] == 13
    assert attackers == {"203.0.113.45": 13}


def test_large_queue_is_processed_in_batches(parser, redis, store, entry, monkeypatch):
    monkeypatch.setattr(main, "BATCH", 2)
    for number in range(5):
        redis.xadd(STREAM, entry("x", event_id=f"id-{number}"))
    assert [parser.step() for _ in range(4)] == [2, 2, 1, 0]
    assert store.summary()[0] == 5


def test_nothing_is_lost_or_repeated_when_saving_fails(parser, redis, store, entry):
    redis.xadd(STREAM, entry("x"))
    save = store.save

    def save_then_fail(events):
        save(events)
        raise ConnectionError("N/A", "the reply was lost", None)

    store.save = save_then_fail
    with pytest.raises(ConnectionError):
        parser.step()
    assert redis.xlen(STREAM) == 1

    store.save = save
    assert parser.step() == 1
    assert store.summary()[0] == 1


def test_refused_event_is_set_aside(parser, redis, store, entry):
    redis.xadd(STREAM, entry("x"))
    store.save = lambda events: {"id-1": "bad field"}
    parser.step()
    assert redis.xlen(STREAM) == 0
    [(_, failed)] = redis.xrange(FAILED)
    assert failed == entry("x") | {"reason": "bad field"}


class FailingParser:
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
    monkeypatch.setattr(main, "MAX_WAIT_SECONDS", 0)
    stop = threading.Event()
    parser = FailingParser([ConnectionError("N/A", "down", None)] * 2, stop)
    main.run(parser, stop)
    assert parser.steps == 3


def test_run_stops_on_a_wrong_password():
    stop = threading.Event()
    with pytest.raises(AuthenticationException):
        main.run(FailingParser([AuthenticationException(401, "")], stop), stop)
