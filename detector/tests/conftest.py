import json
import sys
from pathlib import Path

import pytest

from detector import Detector
from main import RULES, connect_opensearch
from rules import load_rules

# The real parser prepares the events, so these tests fail if the two stop matching.
# It goes last, because both programs have a main.py.
PROJECT = Path(__file__).parents[2]
sys.path.append("/parser" if Path("/parser").is_dir() else str(PROJECT / "parser"))

from normalizer import to_events  # noqa: E402
from store import EventStore  # noqa: E402

INDEXES = {"events": "test-d-events", "alerts": "test-d-alerts", "state": "test-d-state"}


@pytest.fixture(scope="session")
def rules():
    return load_rules(RULES)


@pytest.fixture
def client():
    """A real OpenSearch, using separate indexes that are deleted around each test."""
    client = connect_opensearch()
    names = ",".join(INDEXES.values())
    client.indices.delete(index=names, ignore_unavailable=True)
    yield client
    client.indices.delete(index=names, ignore_unavailable=True)
    client.close()


@pytest.fixture
def store(client):
    store = EventStore(client, INDEXES["events"])
    store.prepare()
    return store


@pytest.fixture
def detector(client, store, rules):
    return Detector(client, rules, **INDEXES)


@pytest.fixture
def add(store):
    """Store raw logs as events, the way the parser does."""
    count = 0

    def add(source_type, *logs):
        nonlocal count
        for raw in logs:
            count += 1
            fields = {
                "event_id": f"id-{count}",
                "source_type": source_type,
                "host": "test-host",
                "path": "/logs/test",
                "collected_at": "2026-12-22T12:00:00+00:00",
                "raw": raw,
            }
            assert store.save(to_events(fields)) == {}

    return add


@pytest.fixture
def samples():
    """The sample logs: {source type: [raw log]}."""
    folder = Path("/samples")
    if not folder.is_dir():
        folder = PROJECT / "samples"
    windows = json.loads((folder / "windows-events.json").read_text())
    return {
        "linux_auth": (folder / "auth.log").read_text().splitlines(),
        "web_access": (folder / "access.log").read_text().splitlines(),
        "windows_event": [json.dumps(event) for event in windows],
    }
