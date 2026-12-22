import pytest
from conftest import ADMIN_PASSWORD, VIEWER_PASSWORD

import auth as auth_module
from auth import FAILURE_SECONDS, MAX_FAILURES, SESSION_SECONDS, Auth, TooManyFailures


def test_correct_password_starts_a_session(auth):
    token = auth.log_in("admin", ADMIN_PASSWORD, "10.0.0.1")
    assert auth.who(token) == "admin"
    assert auth.who(auth.log_in("viewer", VIEWER_PASSWORD, "10.0.0.1")) == "viewer"


@pytest.mark.parametrize(
    "name, password",
    [
        ("admin", "wrong"),
        ("admin", ""),
        ("admin", VIEWER_PASSWORD),
        ("viewer", ADMIN_PASSWORD),
        ("nobody", ADMIN_PASSWORD),
        ("admin", "pässwörd"),
    ],
)
def test_wrong_login_is_refused(auth, name, password):
    assert auth.log_in(name, password, "10.0.0.1") is None


@pytest.mark.parametrize("token", [None, "", "guess"])
def test_unknown_session_is_nobody(auth, token):
    assert auth.who(token) is None


def test_session_ends_after_log_out(auth):
    token = auth.log_in("admin", ADMIN_PASSWORD, "10.0.0.1")
    auth.log_out(token)
    assert auth.who(token) is None


def test_session_ends_after_some_hours(auth, clock):
    token = auth.log_in("admin", ADMIN_PASSWORD, "10.0.0.1")
    clock.now += SESSION_SECONDS - 1
    assert auth.who(token) == "admin"
    clock.now += 1
    assert auth.who(token) is None


def test_guessing_is_stopped_for_one_address(auth, clock):
    for _ in range(MAX_FAILURES):
        assert auth.log_in("admin", "guess", "10.0.0.1") is None
    # Even the right password is refused now, or guessing could go on.
    with pytest.raises(TooManyFailures):
        auth.log_in("admin", ADMIN_PASSWORD, "10.0.0.1")
    assert auth.log_in("admin", ADMIN_PASSWORD, "10.0.0.2")
    clock.now += FAILURE_SECONDS
    assert auth.log_in("admin", ADMIN_PASSWORD, "10.0.0.1")


def test_correct_login_clears_the_failures(auth):
    for _ in range(3):
        for _ in range(MAX_FAILURES - 1):
            auth.log_in("admin", "guess", "10.0.0.1")
        assert auth.log_in("admin", ADMIN_PASSWORD, "10.0.0.1")


def test_memory_is_limited(auth, monkeypatch):
    monkeypatch.setattr(auth_module, "MAX_SESSIONS", 2)
    monkeypatch.setattr(auth_module, "MAX_ADDRESSES", 2)
    tokens = [auth.log_in("admin", ADMIN_PASSWORD, "10.0.0.1") for _ in range(3)]
    assert [auth.who(token) for token in tokens] == [None, "admin", "admin"]
    for number in range(5):
        auth.log_in("admin", "guess", f"10.0.0.{number}")
    assert len(auth.failures) == 2


def test_viewer_is_optional():
    auth = Auth(ADMIN_PASSWORD)
    assert auth.log_in("viewer", "", "10.0.0.1") is None
    assert auth.log_in("viewer", ADMIN_PASSWORD, "10.0.0.1") is None


@pytest.mark.parametrize(
    "passwords, problem",
    [
        (("",), "admin password needs"),
        (("short",), "admin password needs"),
        ((ADMIN_PASSWORD, "short"), "viewer password needs"),
        ((ADMIN_PASSWORD, ADMIN_PASSWORD), "must be different"),
    ],
)
def test_weak_passwords_stop_the_start(passwords, problem):
    with pytest.raises(ValueError, match=problem):
        Auth(*passwords)
