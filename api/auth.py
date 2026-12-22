"""Decide who may use the API: passwords, sessions and a limit on guessing."""

import hmac
import secrets
import time

ADMIN = "admin"
VIEWER = "viewer"  # Can look at everything, but change nothing.

MIN_PASSWORD_LENGTH = 12
SESSION_SECONDS = 12 * 3600
MAX_FAILURES = 10
FAILURE_SECONDS = 15 * 60
# Upper limits, so nobody can fill the memory. The oldest entry makes room.
MAX_SESSIONS = 1000
MAX_ADDRESSES = 10_000


class TooManyFailures(Exception):
    def __init__(self, seconds):
        super().__init__(f"Try again in {seconds} seconds")
        self.seconds = seconds


class Auth:
    """Sessions are kept in memory, so restarting the API logs everyone out."""

    def __init__(self, admin_password, viewer_password="", clock=time.time):
        self.passwords = {ADMIN: admin_password}
        if viewer_password:
            self.passwords[VIEWER] = viewer_password
        for name, password in self.passwords.items():
            if len(password) < MIN_PASSWORD_LENGTH:
                raise ValueError(
                    f"The {name} password needs at least {MIN_PASSWORD_LENGTH} characters"
                )
        if admin_password == viewer_password:
            raise ValueError("The admin and viewer passwords must be different")
        self.clock = clock
        self.sessions = {}  # token: (name, end time)
        self.failures = {}  # address: (count, end time)

    def log_in(self, name, password, address):
        """Return a new session token, or None if the name or password is wrong."""
        now = self.clock()
        count, end = self.failures.get(address, (0, 0))
        if end <= now:
            count, end = 0, now + FAILURE_SECONDS
        if count >= MAX_FAILURES:
            raise TooManyFailures(int(end - now) + 1)

        expected = self.passwords.get(name)
        # Compared in constant time, so the answer time does not hint at the password.
        # An unknown name is compared too, so that it takes just as long.
        same = hmac.compare_digest(
            password.encode(), (expected or self.passwords[ADMIN]).encode()
        )
        if not (same and expected):
            _add(self.failures, address, (count + 1, end), MAX_ADDRESSES)
            return None

        self.failures.pop(address, None)
        token = secrets.token_urlsafe(32)
        _add(self.sessions, token, (name, now + SESSION_SECONDS), MAX_SESSIONS)
        return token

    def who(self, token):
        """Return the name behind a session, or None if it is unknown or has ended."""
        name, end = self.sessions.get(token, (None, 0))
        if end <= self.clock():
            self.sessions.pop(token, None)
            return None
        return name

    def log_out(self, token):
        self.sessions.pop(token, None)


def _add(entries, key, value, limit):
    entries.pop(key, None)  # Moves an existing entry to the end
    entries[key] = value
    while len(entries) > limit:
        del entries[next(iter(entries))]
