"""Ask threat intelligence services what they know about an IP address."""

import logging
import time
from ipaddress import ip_address

import requests
from opensearchpy.exceptions import NotFoundError

log = logging.getLogger("enricher.intel")

# Answers are kept for a day, because free accounts allow few questions.
KEEP_SECONDS = 24 * 3600
MAX_PAUSE_SECONDS = 3600
WRONG_KEY_SECONDS = 3600
# An answer that takes longer than this is not worth holding up an alert for.
WORTH_WAITING_SECONDS = 120

CACHE_MAPPING = {
    "dynamic": "strict",
    "properties": {
        "checked_at": {"type": "date", "format": "epoch_second"},
        "found": {"type": "object", "enabled": False},
    },
}


class Service:
    """A service that is left alone for a while when it refuses or fails."""

    name = url = key_header = ""
    gap = 0  # Seconds between two questions

    def __init__(self, key, url=None):
        self.key = key
        self.url = url or self.url
        self.resume_at = 0
        self.failures = 0

    def check(self, ip):
        """Return what the service knows, or None if it cannot answer now."""
        if time.time() < self.resume_at:
            return None
        try:
            response = requests.get(
                **self.request(ip),
                headers={self.key_header: self.key, "Accept": "application/json"},
                timeout=10,
                allow_redirects=False,
            )
            if response.status_code == 200:
                found = self.read(response.json())
            elif response.status_code in (400, 404, 422):
                found = {}  # The service does not know this address.
            elif response.status_code in (401, 403):
                return self._pause("it rejected the key in .env", WRONG_KEY_SECONDS)
            else:
                wait = response.headers.get("Retry-After", "")
                return self._pause(
                    f"it answered {response.status_code}", int(wait) if wait.isdecimal() else 0
                )
        except (requests.RequestException, ValueError, KeyError, TypeError) as error:
            return self._pause(type(error).__name__)
        self.failures = 0
        self.resume_at = time.time() + self.gap
        return found

    def _pause(self, reason, seconds=0):
        self.failures += 1
        seconds = seconds or min(30 * 2**self.failures, MAX_PAUSE_SECONDS)
        self.resume_at = time.time() + seconds
        log.warning("Not using %s for %d seconds: %s", self.name, seconds, reason)

    def request(self, ip):
        raise NotImplementedError

    def read(self, answer):
        raise NotImplementedError


class AbuseIPDB(Service):
    """Reports from server owners who were attacked. Free: 1,000 checks a day."""

    name = "AbuseIPDB"
    url = "https://api.abuseipdb.com/api/v2/check"
    key_header = "Key"

    def request(self, ip):
        return {"url": self.url, "params": {"ipAddress": ip, "maxAgeInDays": 90}}

    def read(self, answer):
        data = answer["data"]
        return {
            "abuse_score": int(data["abuseConfidenceScore"]),
            "abuse_reports": int(data["totalReports"]),
        }


class VirusTotal(Service):
    """Verdicts from many security companies. Free: 500 checks a day, 4 a minute."""

    name = "VirusTotal"
    url = "https://www.virustotal.com/api/v3/ip_addresses"
    key_header = "x-apikey"
    gap = 15

    def request(self, ip):
        return {"url": f"{self.url}/{ip}"}

    def read(self, answer):
        votes = answer["data"]["attributes"]["last_analysis_stats"]
        return {"vt_malicious": int(votes["malicious"]), "vt_engines": sum(votes.values())}


class Intel:
    def __init__(self, client, services, index):
        self.client = client
        self.services = services
        self.index = index

    def check(self, ip):
        """Return what all services know, and whether more may follow very soon."""
        found, incomplete = {}, False
        # Private addresses mean nothing to others, and should not be shared.
        if not is_public(ip):
            return found, incomplete
        for service in self.services:
            answer = self._remembered(service, ip)
            if answer is None:
                answer = service.check(ip)
                if answer is None:
                    wait = service.resume_at - time.time()
                    incomplete |= wait <= WORTH_WAITING_SECONDS
                    continue
                self.client.index(
                    index=self.index,
                    id=f"{service.name}:{ip}",
                    body={"checked_at": int(time.time()), "found": answer},
                )
            found |= answer
        return found, incomplete

    def _remembered(self, service, ip):
        try:
            saved = self.client.get(index=self.index, id=f"{service.name}:{ip}")["_source"]
        except NotFoundError:
            return None
        fresh = time.time() - saved["checked_at"] < KEEP_SECONDS
        return saved["found"] if fresh else None


def is_public(ip):
    address = ip_address(ip)
    return address.is_global and not address.is_multicast
