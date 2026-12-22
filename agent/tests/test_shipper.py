import pytest
from redis.exceptions import RedisError

from readers import Batch, Entry
from shipper import POSITIONS, STREAM, Shipper, event_id

SOURCE = {"type": "linux_auth", "host": "linux-01"}
PATH = "/logs/auth.log"


def test_entry_and_position_are_stored(redis):
    shipper = Shipper(redis)
    assert shipper.position(SOURCE, PATH) == {}

    shipper.ship(SOURCE, PATH, Batch([Entry("a line", "x:0")], {"offset": 7}))

    [(_, fields)] = redis.xrange(STREAM)
    assert fields["raw"] == "a line"
    assert fields["source_type"] == "linux_auth"
    assert fields["host"] == "linux-01"
    assert fields["path"] == PATH
    assert set(fields) == {
        "event_id",
        "source_type",
        "host",
        "path",
        "collected_at",
        "raw",
    }
    assert shipper.position(SOURCE, PATH) == {"offset": 7}


def test_nothing_is_stored_when_sending_fails(redis, monkeypatch):
    shipper = Shipper(redis)
    batch = Batch([Entry("a line")], {"offset": 7})
    # The connection drops before the transaction is completed.
    monkeypatch.setattr(
        type(redis.pipeline()),
        "execute",
        lambda self: (_ for _ in ()).throw(RedisError),
    )
    with pytest.raises(RedisError):
        shipper.ship(SOURCE, PATH, batch)
    assert redis.exists(STREAM, POSITIONS) == 0


def test_event_id_is_stable_and_specific():
    entry = Entry("same", "file:0")
    assert event_id("a", entry) == event_id("a", Entry("same", "file:0"))
    assert event_id("a", entry) != event_id("b", entry)
    assert event_id("a", entry) != event_id("a", Entry("same", "file:5"))
