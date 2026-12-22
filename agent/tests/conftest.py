import os
from pathlib import Path

import pytest

from main import connect

TEST_DB = "15"


@pytest.fixture
def samples():
    """The samples folder: mounted at /samples in Docker, or read from the repository."""
    mounted = Path("/samples")
    return mounted if mounted.is_dir() else Path(__file__).parents[2] / "samples"


@pytest.fixture
def redis(monkeypatch):
    """A real Redis, using a separate database that is emptied around each test."""
    monkeypatch.setitem(os.environ, "REDIS_DB", TEST_DB)
    client = connect()
    client.flushdb()
    yield client
    client.flushdb()
    client.close()
