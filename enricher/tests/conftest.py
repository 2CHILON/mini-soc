import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from mmdb_writer import MMDBWriter
from netaddr import IPSet

from enricher import Enricher
from geo import Locator
from intel import Intel
from logins import LoginChecker
from main import connect_opensearch

# The real parser and detector prepare the data, so these tests fail if the parts stop
# matching. They go last, because every program has a main.py.
PROJECT = Path(__file__).parents[2]
for part in ("parser", "detector"):
    mounted = Path("/") / part
    sys.path.append(str(mounted if mounted.is_dir() else PROJECT / part))

from detector import Detector  # noqa: E402
from normalizer import to_events  # noqa: E402
from rules import load_rules  # noqa: E402
from store import EventStore  # noqa: E402

EVENTS, ALERTS = "test-e-events", "test-e-alerts"
STATE, DETECTOR_STATE, CACHE = "test-e-state", "test-e-detector-state", "test-e-intel"


def write_database(path):
    """A location database with public addresses in Paris, London and Tokyo."""

    def city(code, country, name, lat, lon):
        return {
            "country": {"iso_code": code, "names": {"en": country}},
            "city": {"names": {"en": name}},
            "location": {"latitude": lat, "longitude": lon, "accuracy_radius": 20},
        }

    writer = MMDBWriter(4, "GeoLite2-City", languages=["en"])
    writer.insert_network(IPSet(["9.1.0.0/16"]), city("FR", "France", "Paris", 48.85, 2.35))
    writer.insert_network(IPSet(["9.2.0.0/16"]), city("GB", "United Kingdom", "London", 51.5, -0.1))
    writer.insert_network(IPSet(["9.3.0.0/16"]), city("JP", "Japan", "Tokyo", 35.7, 139.7))
    writer.insert_network(IPSet(["9.4.0.0/16"]), {"country": {"iso_code": "US"}})
    writer.to_db_file(str(path))


class FakeService:
    """A web server that gives prepared answers and remembers the questions."""

    def __init__(self):
        self.answers = {}
        self.requests = []
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                fake.requests.append(self)
                status, headers, body = fake.answers.get(
                    self.path.partition("?")[0], (404, {}, b"{}")
                )
                body = body if isinstance(body, bytes) else json.dumps(body).encode()
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()


@pytest.fixture
def web():
    fake = FakeService()
    yield fake
    fake.server.shutdown()
    fake.server.server_close()


@pytest.fixture
def locator(tmp_path):
    write_database(tmp_path / "GeoLite2-City.mmdb")
    locator = Locator(tmp_path)
    locator.refresh()
    return locator


@pytest.fixture
def client():
    """A real OpenSearch, using separate indexes that are deleted around each test."""
    client = connect_opensearch()
    names = ",".join((EVENTS, ALERTS, STATE, DETECTOR_STATE, CACHE))
    client.indices.delete(index=names, ignore_unavailable=True)
    yield client
    client.indices.delete(index=names, ignore_unavailable=True)
    client.close()


class FakeMailer:
    def __init__(self):
        self.ready = True
        self.works = True
        self.sent = []

    def send(self, subject, text):
        if self.works:
            self.sent.append((subject, text))
        return self.works


@pytest.fixture
def mailer():
    return FakeMailer()


@pytest.fixture
def detector(client):
    folder = Path("/detector/rules")
    rules = load_rules(folder if folder.is_dir() else PROJECT / "detector" / "rules")
    return Detector(client, rules, EVENTS, ALERTS, DETECTOR_STATE)


@pytest.fixture
def enricher(client, locator, mailer):
    logins = LoginChecker(client, locator, EVENTS, ALERTS, STATE)
    return Enricher(client, locator, logins, Intel(client, [], CACHE), mailer)


@pytest.fixture
def add(client):
    """Store raw logs as events, the way the parser does."""
    store = EventStore(client, EVENTS)
    store.prepare()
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
def alerts(client):
    """Return the stored alerts by title."""

    def alerts():
        client.indices.refresh(index=ALERTS)
        hits = client.search(index=ALERTS, body={"size": 100})["hits"]["hits"]
        return sorted((hit["_source"] for hit in hits), key=lambda alert: alert["title"])

    return alerts


@pytest.fixture
def samples():
    folder = Path("/samples")
    return folder if folder.is_dir() else PROJECT / "samples"
