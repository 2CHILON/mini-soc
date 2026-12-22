import pytest
from conftest import ADMIN_PASSWORD, log_in
from fastapi.testclient import TestClient
from opensearchpy.exceptions import AuthenticationException, ConnectionError

from auth import MAX_FAILURES, SESSION_SECONDS
from main import create_app

ID = "0" * 64
PRIVATE = [
    ("POST", "/api/logout"),
    ("GET", "/api/me"),
    ("GET", "/api/stats"),
    ("GET", "/api/alerts"),
    ("GET", f"/api/alerts/{ID}"),
    ("PATCH", f"/api/alerts/{ID}"),
    ("GET", "/api/events"),
]


def test_the_list_of_private_pages_is_complete(visitor):
    paths = visitor.get("/openapi.json").json()["paths"]
    found = {(method.upper(), path) for path, methods in paths.items() for method in methods}
    private = {(method, path.replace(ID, "{alert_id}")) for method, path in PRIVATE}
    assert found == private | {("GET", "/api/health"), ("POST", "/api/login")}


@pytest.mark.parametrize("method, path", PRIVATE)
def test_nothing_is_shown_without_a_login(visitor, method, path):
    assert visitor.request(method, path).status_code == 401
    visitor.cookies.set("session", "guess")
    assert visitor.request(method, path).status_code == 401


def test_health_needs_no_login(visitor):
    assert visitor.get("/api/health").json() == {"status": "ok"}


def test_login_and_logout(visitor):
    answer = log_in(visitor, "admin", ADMIN_PASSWORD)
    assert answer.json() == {"username": "admin", "can_edit": True}
    assert visitor.get("/api/me").json() == {"username": "admin", "can_edit": True}

    token = visitor.cookies["session"]
    assert visitor.post("/api/logout").status_code == 204
    assert "session" not in visitor.cookies
    # The old cookie is useless, even to someone who copied it.
    visitor.cookies.set("session", token)
    assert visitor.get("/api/me").status_code == 401


def test_viewer_cannot_edit(viewer):
    assert viewer.get("/api/me").json() == {"username": "viewer", "can_edit": False}


def test_cookie_is_protected(visitor):
    cookie = log_in(visitor, "admin", ADMIN_PASSWORD).headers["set-cookie"]
    for part in ("HttpOnly", "SameSite=strict", f"Max-Age={SESSION_SECONDS}"):
        assert part in cookie
    assert "Secure" not in cookie  # A plain http address, such as localhost
    secure = TestClient(visitor.app, base_url="https://testserver")
    assert "Secure" in log_in(secure, "admin", ADMIN_PASSWORD).headers["set-cookie"]


def test_wrong_logins_look_the_same_and_are_limited(visitor):
    answers = [log_in(visitor, "admin", "wrong"), log_in(visitor, "nobody", "wrong")]
    assert {answer.status_code for answer in answers} == {401}
    assert answers[0].json() == answers[1].json()
    for _ in range(MAX_FAILURES - 2):
        log_in(visitor, "admin", "wrong")
    answer = log_in(visitor, "admin", ADMIN_PASSWORD)
    assert answer.status_code == 429
    assert int(answer.headers["retry-after"]) > 0


def test_a_form_on_another_website_cannot_log_in(visitor):
    text = f'{{"username": "admin", "password": "{ADMIN_PASSWORD}"}}'
    answer = visitor.post("/api/login", content=text, headers={"Content-Type": "text/plain"})
    assert answer.status_code == 422


def test_answers_are_not_cached(viewer):
    answer = viewer.get("/api/me")
    assert answer.headers["cache-control"] == "no-store"
    assert answer.headers["x-content-type-options"] == "nosniff"


@pytest.mark.parametrize(
    "error",
    [
        ConnectionError("N/A", "secret-server", OSError("secret")),
        AuthenticationException(401, "secret", {}),
    ],
)
def test_database_problems_are_not_explained_to_visitors(auth, error):
    class Broken:
        def stats(self, period):
            raise error

    browser = TestClient(create_app(Broken(), auth))
    log_in(browser, "admin", ADMIN_PASSWORD)
    answer = browser.get("/api/stats")
    assert answer.status_code == 503
    assert "secret" not in answer.text
