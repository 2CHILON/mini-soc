import json
import os
from pathlib import Path

import pytest

from main import connect_opensearch, connect_redis
from store import EventStore

TEST_DB = "14"
TEST_INDEX = "test-events"


@pytest.fixture
def raw_samples():
    """The sample logs, as the agent would send them: {source type: [raw log]}."""
    folder = Path("/samples")
    if not folder.is_dir():
        folder = Path(__file__).parents[2] / "samples"
    windows = json.loads((folder / "windows-events.json").read_text())
    return {
        "linux_auth": (folder / "auth.log").read_text().splitlines(),
        "web_access": (folder / "access.log").read_text().splitlines(),
        "windows_event": [json.dumps(event) for event in windows],
    }


@pytest.fixture
def redis(monkeypatch):
    """A real Redis, using a separate database that is emptied around each test."""
    monkeypatch.setitem(os.environ, "REDIS_DB", TEST_DB)
    client = connect_redis()
    client.flushdb()
    yield client
    client.flushdb()
    client.close()


@pytest.fixture
def store():
    """A real OpenSearch, using a separate index that is deleted around each test."""
    client = connect_opensearch()
    client.indices.delete(index=TEST_INDEX, ignore_unavailable=True)
    store = EventStore(client, TEST_INDEX)
    store.prepare()
    yield store
    client.indices.delete(index=TEST_INDEX, ignore_unavailable=True)
    client.close()


@pytest.fixture
def entry():
    """Build one Redis entry, with the fields that the agent sends."""

    def build(raw, source_type="linux_auth", event_id="id-1", **fields):
        return {
            "event_id": event_id,
            "source_type": source_type,
            "host": "test-host",
            "path": "/logs/test",
            "collected_at": "2026-12-22T12:00:00+00:00",
            "raw": raw,
        } | fields

    return build
