import pytest
from conftest import ADMIN_PASSWORD, log_in
from fastapi.testclient import TestClient

from main import create_app
from search import Search

pytestmark = pytest.mark.usefixtures("data")


def get(browser, path, **params):
    answer = browser.get(f"/api/{path}", params=params)
    assert answer.status_code == 200, answer.text
    return answer.json()


def titles(page):
    return {alert["title"] for alert in page["items"]}


def find(browser, title):
    [alert] = [a for a in get(browser, "alerts")["items"] if a["title"] == title]
    return alert


def test_alerts_are_listed_newest_first(viewer):
    page = get(viewer, "alerts")
    assert page["total"] == len(page["items"]) > 5
    times = [alert["last_seen"] for alert in page["items"]]
    assert times == sorted(times, reverse=True)


def test_alert_has_what_the_other_parts_found(viewer):
    alert = find(viewer, "SSH Brute Force")
    assert alert["level"] == "high"
    assert alert["status"] == "open"
    assert alert["mitre_techniques"] == ["T1110.001"]
    assert alert["src_ip"] == ["203.0.113.45"]
    assert alert["event_count"] == 12
    [source] = alert["sources"]
    assert source["city"] == "Amsterdam"
    assert source["location"] == {"lat": 52.37, "lon": 4.9}
    assert source["demo"] is True
    assert source["abuse_score"] is None


def test_alert_details_include_the_original_logs(viewer):
    alert = get(viewer, "alerts/" + find(viewer, "SSH Brute Force")["id"])
    assert len(alert["events"]) == 10
    assert all("Failed password" in event["raw"] for event in alert["events"])


def test_alert_filters(viewer):
    total = get(viewer, "alerts")["total"]
    high = get(viewer, "alerts", level="high")
    assert {alert["level"] for alert in high["items"]} == {"high"}
    assert 0 < high["total"] < total
    assert "SSH Brute Force" in titles(get(viewer, "alerts", ip="203.0.113.45"))
    assert titles(get(viewer, "alerts", ip="203.0.113.90")) == {"Web Scanner User Agent"}
    assert get(viewer, "alerts", ip="203.0.113.0/24")["total"] > 3
    assert get(viewer, "alerts", ip="2001:db8::1")["total"] == 0


def test_period_includes_attacks_that_were_going_on(viewer):
    # The passwords were guessed from 10:02:05 to 10:03:44, and the two logins of the
    # traveller were at 09:58 and 10:21.
    expected = {"SSH Brute Force", "Impossible Travel"}
    during = {"since": "2026-12-22T10:03:00Z", "until": "2026-12-22T10:03:01Z"}
    assert titles(get(viewer, "alerts", **during)) == expected
    assert get(viewer, "alerts", since="2026-12-23T00:00:00Z")["total"] == 0
    # The same moment, written with the time zone of Nairobi
    nairobi = {"since": "2026-12-22T13:03:00+03:00", "until": "2026-12-22T13:03:01+03:00"}
    assert titles(get(viewer, "alerts", **nairobi)) == expected


def test_pages_do_not_overlap(viewer):
    everything = [event["id"] for event in get(viewer, "events", limit=100)["items"]]
    pages = []
    for offset in range(0, len(everything), 7):
        page = get(viewer, "events", limit=7, offset=offset)
        assert page["total"] == len(everything)
        pages += [event["id"] for event in page["items"]]
    assert pages == everything
    assert get(viewer, "events", offset=9900, limit=100)["items"] == []


def test_event_filters(viewer):
    failed = get(viewer, "events", event_type="login_failed", user="maria")
    assert [event["src_ip"] for event in failed["items"]] == ["203.0.113.45"]
    assert get(viewer, "events", host="other")["total"] == 0
    assert get(viewer, "events", ip="203.0.113.90")["total"] == 2
    found = get(viewer, "events", text="UNION select")
    assert [event["http_status"] for event in found["items"]] == [500]
    # These would be commands in OpenSearch's own search language.
    assert get(viewer, "events", text='* OR _exists_:raw "')["total"] == 0


@pytest.mark.parametrize(
    "path, params",
    [
        ("alerts", {"level": "hgih"}),
        ("alerts", {"levle": "high"}),
        ("alerts", {"ip": "1.2.3"}),
        ("alerts", {"limit": 101}),
        ("events", {"offset": 9901}),
        ("events", {"since": "2026-12-22T10:00:00"}),  # No time zone
        ("events", {"since": "yesterday"}),
        ("stats", {"until": "never"}),
        ("alerts/not-an-id", {}),
    ],
)
def test_mistakes_are_explained(viewer, path, params):
    assert viewer.get(f"/api/{path}", params=params).status_code == 422


def test_stats(viewer):
    stats = get(viewer, "stats")
    alerts = get(viewer, "alerts")["total"]
    assert stats["alerts"] == alerts
    assert stats["events"] == get(viewer, "events")["total"]
    assert stats["event_types"]["login_failed"] == 12
    assert sum(stats["levels"].values()) == alerts
    assert stats["statuses"] == {"open": alerts}
    assert stats["rules"]["SSH Brute Force"] == 1
    assert stats["techniques"]["T1110.001"] == 1
    assert sum(sum(bar["levels"].values()) for bar in stats["timeline"]) == alerts
    sources = {source["ip"]: source for source in stats["sources"]}
    assert sources["203.0.113.45"]["city"] == "Amsterdam"
    assert sources["192.0.2.80"]["country"] == "Brazil"
    counts = [source["alerts"] for source in stats["sources"]]
    assert counts == sorted(counts, reverse=True)


def test_stats_of_a_quiet_period(viewer):
    stats = get(viewer, "stats", since="2027-01-01T00:00:00Z")
    assert stats["events"] == stats["alerts"] == 0
    assert stats["timeline"] == stats["sources"] == []


def test_admin_changes_the_status(admin):
    before = find(admin, "User Account Created")
    path = f"/api/alerts/{before['id']}"
    answer = admin.patch(path, json={"status": "closed"})
    assert answer.status_code == 200
    try:
        after = find(admin, "User Account Created")
        assert after["status"] == "closed"
        assert after["status_at"]
        assert after | {"status": "open", "status_at": None} == before
        assert titles(get(admin, "alerts", status="closed")) == {"User Account Created"}
        assert "User Account Created" not in titles(get(admin, "alerts", status="open"))
        assert get(admin, "stats")["statuses"]["closed"] == 1
    finally:
        assert admin.patch(path, json={"status": "open"}).status_code == 200
    assert "User Account Created" in titles(get(admin, "alerts", status="open"))


def test_viewer_cannot_change_the_status(viewer):
    alert = find(viewer, "SSH Brute Force")
    answer = viewer.patch(f"/api/alerts/{alert['id']}", json={"status": "closed"})
    assert answer.status_code == 403
    assert find(viewer, "SSH Brute Force")["status"] == "open"


def test_only_known_changes_are_accepted(admin):
    path = "/api/alerts/" + find(admin, "SSH Brute Force")["id"]
    assert admin.patch(path, json={"status": "gone"}).status_code == 422
    assert admin.patch(path, json={}).status_code == 422


def test_unknown_alert(admin):
    path = "/api/alerts/" + "0" * 64
    assert admin.get(path).status_code == 404
    assert admin.patch(path, json={"status": "closed"}).status_code == 404


def test_before_the_first_log(opensearch, auth):
    browser = TestClient(create_app(Search(opensearch, "test-a-none", "test-a-none"), auth))
    log_in(browser, "admin", ADMIN_PASSWORD)
    assert get(browser, "alerts") == get(browser, "events") == {"total": 0, "items": []}
    stats = get(browser, "stats")
    assert stats["events"] == stats["alerts"] == 0
    path = "/api/alerts/" + "0" * 64
    assert browser.get(path).status_code == 404
    assert browser.patch(path, json={"status": "closed"}).status_code == 404
    assert not opensearch.indices.exists(index="test-a-none")
