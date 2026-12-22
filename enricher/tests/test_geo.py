import io
import os
import tarfile
import time

import pytest
from conftest import write_database

from geo import DAY, Locator, describe, distance_km


def archive(tmp_path):
    """A download the way MaxMind packs it: the database is inside a dated folder."""
    source = tmp_path / "source.mmdb"
    write_database(source)
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w:gz") as tar:
        tar.add(source, "GeoLite2-City_20261222/GeoLite2-City.mmdb")
    return data.getvalue()


@pytest.fixture
def folder(tmp_path):
    folder = tmp_path / "data"
    folder.mkdir()
    return folder


def test_place_of_an_address(locator):
    place = locator.locate("9.1.2.3")
    assert describe(place) == "Paris, France"
    assert place["country_code"] == "FR"
    assert place["location"] == {"lat": 48.85, "lon": 2.35}
    assert locator.locate("9.4.0.1") == {"country_code": "US", "country": "US"}


@pytest.mark.parametrize("ip", ["10.0.0.1", "127.0.0.1", "8.8.8.8", "::1"])
def test_unknown_addresses_have_no_place(locator, ip):
    if ":" in ip:
        locator.reader = None  # The small test database only has IPv4.
    assert locator.locate(ip) is None


def test_sample_addresses_are_marked_as_demo(folder):
    locator = Locator(folder)
    locator.refresh()
    assert not locator.has_database
    assert describe(locator.locate("198.51.100.20")) == "Nairobi, Kenya (demo)"
    assert locator.locate("9.1.2.3") is None


def test_download(web, folder, tmp_path):
    web.answers["/db"] = (200, {}, archive(tmp_path))
    locator = Locator(folder, "123", "key", f"{web.url}/db")
    locator.refresh()
    assert locator.locate("9.3.0.1")["city"] == "Tokyo"
    assert web.requests[0].headers["Authorization"] == "Basic MTIzOmtleQ=="
    locator.refresh()
    assert len(web.requests) == 1
    assert [path.name for path in folder.iterdir()] == ["GeoLite2-City.mmdb"]


def test_old_database_is_replaced(web, folder, tmp_path):
    path = folder / "GeoLite2-City.mmdb"
    write_database(path)
    os.utime(path, (time.time() - 4 * DAY,) * 2)
    web.answers["/db"] = (200, {}, archive(tmp_path))
    locator = Locator(folder, "123", "key", f"{web.url}/db")
    locator.refresh()
    assert time.time() - path.stat().st_mtime < DAY
    assert locator.locate("9.3.0.1")


@pytest.mark.parametrize(
    ("status", "damage", "message"),
    [
        (401, lambda data: b"", "MAXMIND_LICENSE_KEY"),
        (429, lambda data: b"", "429"),
        (200, lambda data: b"not an archive", "ReadError"),
        (200, lambda data: data[: len(data) // 2], "retrying in an hour"),
    ],
)
def test_failed_download_keeps_the_old_database(
    web, folder, tmp_path, caplog, status, damage, message
):
    path = folder / "GeoLite2-City.mmdb"
    write_database(path)
    os.utime(path, (time.time() - 4 * DAY,) * 2)
    web.answers["/db"] = (status, {}, damage(archive(tmp_path)))
    locator = Locator(folder, "123", "secret-key", f"{web.url}/db")
    locator.refresh()
    locator.refresh()
    assert locator.locate("9.1.2.3")
    assert len(web.requests) == 1
    assert message in caplog.text
    assert "secret-key" not in caplog.text


def test_database_is_deleted_after_30_days(folder):
    path = folder / "GeoLite2-City.mmdb"
    write_database(path)
    locator = Locator(folder)
    locator.refresh()
    os.utime(path, (time.time() - 31 * DAY,) * 2)
    locator.refresh()
    assert not path.exists()
    assert locator.locate("9.1.2.3") is None


def test_distance():
    paris = {"location": {"lat": 48.85, "lon": 2.35}}
    tokyo = {"location": {"lat": 35.7, "lon": 139.7}}
    assert distance_km(paris, tokyo) == pytest.approx(9710, abs=20)
    assert distance_km(paris | {"accuracy_km": 100}, tokyo) == pytest.approx(9610, abs=20)
    assert distance_km(paris | {"accuracy_km": 100}, paris) == 0
