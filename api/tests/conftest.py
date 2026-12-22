import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from auth import Auth
from main import connect_opensearch, create_app
from search import Search

# The real parser, detector and enricher prepare the data, so these tests fail if the
# parts stop matching. They go last, because every program has a main.py.
PROJECT = Path(__file__).parents[2]


def part(name):
    mounted = Path("/") / name
    return mounted if mounted.is_dir() else PROJECT / name


sys.path.extend(str(part(name)) for name in ("parser", "detector", "enricher"))

from detector import Detector  # noqa: E402
from enricher import Enricher  # noqa: E402
from geo import Locator  # noqa: E402
from intel import Intel  # noqa: E402
from logins import LoginChecker  # noqa: E402
from normalizer import to_events  # noqa: E402
from notify import Mailer  # noqa: E402
from rules import load_rules  # noqa: E402
from store import EventStore  # noqa: E402

EVENTS, ALERTS = "test-a-events", "test-a-alerts"
STATE, DETECTOR_STATE, CACHE = "test-a-state", "test-a-detector-state", "test-a-intel"

ADMIN_PASSWORD = "admin-password-1"
VIEWER_PASSWORD = "viewer-password-1"


class Clock:
    now = 1_000_000

    def __call__(self):
        return self.now


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def auth(clock):
    return Auth(ADMIN_PASSWORD, VIEWER_PASSWORD, clock)


@pytest.fixture(scope="session")
def opensearch():
    """A real OpenSearch, using separate indexes that are deleted around the tests."""
    client = connect_opensearch()
    names = ",".join((EVENTS, ALERTS, STATE, DETECTOR_STATE, CACHE))
    client.indices.delete(index=names, ignore_unavailable=True)
    yield client
    client.indices.delete(index=names, ignore_unavailable=True)
    client.close()


@pytest.fixture(scope="session")
def data(opensearch, tmp_path_factory):
    """Store the sample logs, detect the attacks in them and enrich the alerts."""
    store = EventStore(opensearch, EVENTS)
    store.prepare()
    count = 0
    for source_type, name in (("linux_auth", "auth.log"), ("web_access", "access.log")):
        for raw in (part("samples") / name).read_text().splitlines():
            count += 1
            fields = {
                "event_id": f"id-{count}",
                "source_type": source_type,
                "host": "test-host",
                "path": f"/logs/{name}",
                "collected_at": "2026-12-22T12:00:00+00:00",
                "raw": raw,
            }
            assert store.save(to_events(fields)) == {}
    Detector(
        opensearch, load_rules(part("detector") / "rules"), EVENTS, ALERTS, DETECTOR_STATE
    ).step()
    locator = Locator(tmp_path_factory.mktemp("locations"))  # Knows only the demo places
    logins = LoginChecker(opensearch, locator, EVENTS, ALERTS, STATE)
    intel = Intel(opensearch, [], CACHE)
    Enricher(opensearch, locator, logins, intel, Mailer("", 0, "", "")).step()
    opensearch.indices.refresh(index=f"{EVENTS},{ALERTS}")


@pytest.fixture
def visitor(opensearch, auth):
    """A browser that is not logged in."""
    return TestClient(create_app(Search(opensearch, EVENTS, ALERTS), auth))


def log_in(browser, name, password):
    return browser.post("/api/login", json={"username": name, "password": password})


@pytest.fixture
def viewer(visitor):
    assert log_in(visitor, "viewer", VIEWER_PASSWORD).status_code == 200
    return visitor


@pytest.fixture
def admin(visitor):
    assert log_in(visitor, "admin", ADMIN_PASSWORD).status_code == 200
    return visitor
