import os
import sys
from pathlib import Path

import pytest
from opensearchpy import OpenSearch

import main as simulator  # noqa: F401  Loaded first, because every part has a main.py.

# The real parts read the simulated logs, so these tests fail if the two stop matching.
PROJECT = Path(__file__).parents[2]


def part(name):
    mounted = Path("/") / name
    return mounted if mounted.is_dir() else PROJECT / name


sys.path.extend(str(part(name)) for name in ("agent", "parser", "detector", "enricher"))

from detector import Detector  # noqa: E402
from enricher import Enricher  # noqa: E402
from geo import Locator  # noqa: E402
from intel import Intel  # noqa: E402
from logins import LoginChecker  # noqa: E402
from normalizer import to_events  # noqa: E402
from notify import Mailer  # noqa: E402
from readers import read_new  # noqa: E402
from rules import load_rules  # noqa: E402
from shipper import event_id  # noqa: E402
from store import EventStore  # noqa: E402

EVENTS, ALERTS = "test-s-events", "test-s-alerts"
STATE, DETECTOR_STATE, CACHE = "test-s-state", "test-s-detector-state", "test-s-intel"
FILES = {
    "auth.log": ("linux_auth", "linux-01"),
    "access.log": ("web_access", "web-01"),
    "simulated-attack.json": ("windows_event", "win-01"),
}


def read_events(folder):
    """Read the logs in a folder the way the agent and the parser do."""
    events = []
    for name, (source_type, host) in FILES.items():
        for batch in read_new(folder / name, {}):
            for entry in batch.entries:
                fields = {
                    "event_id": event_id(host, entry),
                    "source_type": source_type,
                    "host": host,
                    "path": f"/logs/{name}",
                    "collected_at": "2099-01-01T00:00:00+00:00",
                    "raw": entry.raw,
                }
                events += to_events(fields)
    return events


@pytest.fixture
def client():
    """A real OpenSearch, using separate indexes that are deleted around each test."""
    client = OpenSearch(
        os.environ.get("OPENSEARCH_URL", "https://localhost:9200"),
        http_auth=("admin", os.environ.get("OPENSEARCH_PASSWORD", "")),
        # The local server has a self-signed demo certificate.
        verify_certs=False,
        ssl_show_warn=False,
        timeout=30,
    )
    names = ",".join((EVENTS, ALERTS, STATE, DETECTOR_STATE, CACHE))
    client.indices.delete(index=names, ignore_unavailable=True)
    yield client
    client.indices.delete(index=names, ignore_unavailable=True)
    client.close()


@pytest.fixture
def find_alerts(client, tmp_path):
    """Detect the attacks in a folder of logs. Returns all alerts so far."""
    store = EventStore(client, EVENTS)
    store.prepare()
    rules = load_rules(part("detector") / "rules")
    detector = Detector(client, rules, EVENTS, ALERTS, DETECTOR_STATE)
    locator = Locator(tmp_path)  # Knows only the demo places
    logins = LoginChecker(client, locator, EVENTS, ALERTS, STATE)
    enricher = Enricher(
        client, locator, logins, Intel(client, [], CACHE), Mailer("", 0, "", "")
    )

    def find_alerts(folder):
        assert store.save(read_events(folder)) == {}
        detector.step()
        enricher.step()
        client.indices.refresh(index=ALERTS)
        hits = client.search(index=ALERTS, body={"size": 100})["hits"]["hits"]
        return [hit["_source"] for hit in hits]

    return find_alerts
