"""Find out where an IP address is, with MaxMind's free GeoLite2 City database."""

import logging
import os
import shutil
import tarfile
import tempfile
import time
import tomllib
import zlib
from ipaddress import ip_address, ip_network
from math import asin, cos, radians, sin, sqrt
from pathlib import Path

import maxminddb
import requests
from urllib3.exceptions import HTTPError

log = logging.getLogger("enricher.geo")

URL = "https://download.maxmind.com/geoip/databases/GeoLite2-City/download?suffix=tar.gz"
DEMO = Path(__file__).parent / "demo-locations.toml"

DAY = 24 * 3600
REFRESH_SECONDS = 3 * DAY  # MaxMind publishes updates twice a week.
EXPIRE_SECONDS = 30 * DAY  # Its license does not allow using older copies.
RETRY_SECONDS = 3600
EARTH_RADIUS_KM = 6371


class DownloadFailed(Exception):
    pass


class Locator:
    def __init__(self, folder, account_id="", license_key="", url=URL):
        self.path = Path(folder) / "GeoLite2-City.mmdb"
        self.login = (account_id, license_key)
        self.url = url
        self.reader = None
        self.retry_at = 0
        demo = tomllib.loads(DEMO.read_text(encoding="utf-8"))["place"]
        self.demo = [(ip_network(place.pop("network")), place) for place in demo]

    @property
    def has_database(self):
        return self.reader is not None

    def refresh(self):
        """Open the database, first downloading it if it is missing or old."""
        now = time.time()
        age = now - self.path.stat().st_mtime if self.path.exists() else None
        if age is not None and age > EXPIRE_SECONDS:
            log.warning("The location database is too old to use, deleting it")
            self._close()
            self.path.unlink()
            age = None
        if all(self.login) and now >= self.retry_at and (age is None or age > REFRESH_SECONDS):
            try:
                self._download()
                log.info("Downloaded the location database")
            except DownloadFailed as error:
                self.retry_at = now + RETRY_SECONDS
                log.warning("No new location database, retrying in an hour: %s", error)
        if self.reader is None and self.path.exists():
            self.reader = maxminddb.open_database(self.path)

    def locate(self, ip):
        """Return the place of an address, or None if it is not known."""
        address = ip_address(ip)
        for network, place in self.demo:
            if address in network:
                return place | {"demo": True}
        record = (self.reader.get(address) if self.reader else None) or {}
        country = record.get("country", {})
        if "iso_code" not in country:
            return None
        place = {
            "country_code": country["iso_code"],
            "country": country.get("names", {}).get("en", country["iso_code"]),
        }
        if city := record.get("city", {}).get("names", {}).get("en"):
            place["city"] = city
        location = record.get("location", {})
        if "latitude" in location and "longitude" in location:
            place["location"] = {"lat": location["latitude"], "lon": location["longitude"]}
            place["accuracy_km"] = location.get("accuracy_radius", 0)
        return place

    def _download(self):
        try:
            with (
                requests.get(self.url, auth=self.login, stream=True, timeout=60) as response,
                tempfile.TemporaryDirectory(dir=self.path.parent) as folder,
            ):
                if response.status_code in (401, 403):
                    raise DownloadFailed(
                        "MaxMind rejected MAXMIND_ACCOUNT_ID or MAXMIND_LICENSE_KEY"
                    )
                if response.status_code != 200:
                    raise DownloadFailed(f"MaxMind answered {response.status_code}")
                new = Path(folder) / "new.mmdb"
                with tarfile.open(fileobj=response.raw, mode="r|gz") as archive:
                    for member in archive:
                        if member.isfile() and member.name.endswith(".mmdb"):
                            with open(new, "wb") as file:
                                shutil.copyfileobj(archive.extractfile(member), file)
                            break
                    else:
                        raise DownloadFailed("there is no database in the download")
                # An incomplete file fails here, before it replaces a good one.
                maxminddb.open_database(new).close()
                self._close()
                os.replace(new, self.path)
        except (
            requests.RequestException,
            HTTPError,
            OSError,
            EOFError,
            zlib.error,
            tarfile.TarError,
            maxminddb.InvalidDatabaseError,
        ) as error:
            # Only the type: the full text can contain a private download link.
            raise DownloadFailed(type(error).__name__) from error

    def _close(self):
        if self.reader:
            self.reader.close()
            self.reader = None


def distance_km(a, b):
    """Return the shortest distance between two places, less how uncertain they are.

    The database only knows roughly where an address is. Taking the uncertainty off
    keeps two places that might be close together from looking far apart.
    """
    lat_a, lat_b = radians(a["location"]["lat"]), radians(b["location"]["lat"])
    lon = radians(b["location"]["lon"] - a["location"]["lon"])
    half = sin((lat_b - lat_a) / 2) ** 2 + cos(lat_a) * cos(lat_b) * sin(lon / 2) ** 2
    distance = 2 * EARTH_RADIUS_KM * asin(sqrt(min(half, 1)))
    return max(distance - a.get("accuracy_km", 0) - b.get("accuracy_km", 0), 0)


def describe(place):
    """Return a place as text, such as "Nairobi, Kenya"."""
    names = [place[key] for key in ("city", "country") if place.get(key)]
    return ", ".join(names) + (" (demo)" if place.get("demo") else "")
