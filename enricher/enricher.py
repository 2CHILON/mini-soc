"""Add what is known about the source to each new alert, then send it."""

import logging
from datetime import datetime, timedelta, timezone

from opensearchpy import helpers
from opensearchpy.exceptions import NotFoundError, RequestError

from intel import CACHE_MAPPING, WORTH_WAITING_SECONDS
from logins import STATE_MAPPING
from notify import LEVELS, compose

log = logging.getLogger("enricher")

PAGE = 100
MAX_IN_EMAIL = 500

KEYWORD = {"type": "keyword"}
# Added to the alerts of the detector.
ALERT_FIELDS = {
    "sources": {  # One for each address in src_ip
        "properties": {
            "ip": {"type": "ip"},
            "country_code": KEYWORD,
            "country": KEYWORD,
            "city": KEYWORD,
            "location": {"type": "geo_point"},
            "accuracy_km": {"type": "integer"},
            "demo": {"type": "boolean"},  # An invented place, for the sample logs
            "abuse_score": {"type": "integer"},  # AbuseIPDB, 0 to 100
            "abuse_reports": {"type": "integer"},
            "vt_malicious": {"type": "integer"},  # VirusTotal
            "vt_engines": {"type": "integer"},
        }
    },
    "enriched_at": {"type": "date"},
    "notified_at": {"type": "date"},
}


class Enricher:
    def __init__(self, client, locator, logins, intel, mailer, level="medium"):
        self.client = client
        self.locator = locator
        self.logins = logins
        self.intel = intel
        self.mailer = mailer
        self.levels = LEVELS[LEVELS.index(level) :]
        self.alerts = logins.alerts
        self.prepared = False

    def prepare(self):
        """Create the indexes. Returns False if the detector has not started yet."""
        try:
            self.client.indices.put_mapping(
                index=self.alerts, body={"properties": ALERT_FIELDS}
            )
        except NotFoundError:
            return False
        for index, mapping in (
            (self.intel.index, CACHE_MAPPING),
            (self.logins.state, STATE_MAPPING),
        ):
            try:
                self.client.indices.create(
                    index=index,
                    body={
                        "settings": {"number_of_shards": 1, "number_of_replicas": 0},
                        "mappings": mapping,
                    },
                )
            except RequestError as error:
                if error.error != "resource_already_exists_exception":
                    raise
        return True

    def step(self):
        """Handle everything that is new. Returns True if there is more to do now."""
        if not self.prepared:
            self.prepared = self.prepare()
            if not self.prepared:
                log.info("Waiting for the detector to start")
                return False
        self.locator.refresh()
        more = self.logins.step()
        self.client.indices.refresh(index=self.alerts)
        self.enrich()
        self.client.indices.refresh(index=self.alerts)
        self.notify()
        return more

    def enrich(self):
        now = datetime.now(timezone.utc)
        too_long = timedelta(seconds=WORTH_WAITING_SECONDS)
        for hit in self._alerts([_missing("enriched_at")], PAGE):
            alert = hit["_source"]
            sources, incomplete = [], False
            for ip in alert["src_ip"]:
                found, more = self.intel.check(ip)
                sources.append({"ip": ip} | (self.locator.locate(ip) or {}) | found)
                incomplete |= more
            # A service that is busy may delay an alert, but only for a short time.
            if incomplete and now - datetime.fromisoformat(alert["created_at"]) < too_long:
                continue
            self.client.update(
                index=self.alerts,
                id=hit["_id"],
                body={"doc": {"sources": sources, "enriched_at": now.isoformat()}},
                # The detector may be adding events to the same alert.
                params={"retry_on_conflict": 3},
            )

    def notify(self):
        if not self.mailer.ready:
            return
        hits = self._alerts(
            [
                {"exists": {"field": "enriched_at"}},
                _missing("notified_at"),
                {"terms": {"level": self.levels}},
            ],
            MAX_IN_EMAIL,
        )
        if not hits or not self.mailer.send(*compose([hit["_source"] for hit in hits])):
            return
        # Marked after sending. If that fails they are sent again, which is better
        # than an alert that nobody hears about.
        now = datetime.now(timezone.utc).isoformat()
        helpers.bulk(
            self.client,
            [
                {
                    "_op_type": "update",
                    "_index": self.alerts,
                    "_id": hit["_id"],
                    "retry_on_conflict": 3,
                    "doc": {"notified_at": now},
                }
                for hit in hits
            ],
            refresh=True,
        )
        log.info("Sent an email about %d alerts", len(hits))

    def _alerts(self, filters, size):
        body = {
            "query": {"bool": {"filter": filters}},
            "size": size,
            "sort": [{"created_at": "asc"}],
        }
        return self.client.search(index=self.alerts, body=body)["hits"]["hits"]


def _missing(field):
    return {"bool": {"must_not": {"exists": {"field": field}}}}
