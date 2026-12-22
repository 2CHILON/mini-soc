"""Find logins from unusual places.

Sigma rules describe what an event looks like. They cannot compare a login with the
places an account used before, so these two rules are code.
"""

import hashlib
import json
import logging
from datetime import datetime, timezone

from opensearchpy.exceptions import ConflictError, NotFoundError

from geo import distance_km

log = logging.getLogger("enricher.logins")

PAGE = 200
HISTORY_DAYS = 90
# Faster than an airliner. Short distances are ignored, as locations are not exact.
MAX_KMH = 1000
MIN_KM = 500
HOUR = 3600 * 1000

KEYWORD = {"type": "keyword"}
STATE_MAPPING = {
    "dynamic": "strict",
    "properties": {"fingerprint": KEYWORD, "position": {"type": "long"}},
}

MITRE = {"mitre_tactics": ["Initial Access"], "mitre_techniques": ["T1078"]}
NEW_COUNTRY = MITRE | {
    "rule_id": "0c7e3b52-6f0d-4d7a-9a41-5b8e2c1f7d90",
    "title": "Login From New Country",
    "description": "An account logged in from a country that it did not use in the "
    f"{HISTORY_DAYS} days before.",
    "level": "medium",
}
IMPOSSIBLE_TRAVEL = MITRE | {
    "rule_id": "b2d4f8a6-1c35-4e79-8f60-3a9d7e5b0c14",
    "title": "Impossible Travel",
    "description": "An account logged in from two places that are too far apart for "
    "the time between the logins.",
    "level": "high",
}


class LoginChecker:
    def __init__(self, client, locator, events, alerts, state):
        self.client = client
        self.locator = locator
        self.events = events
        self.alerts = alerts
        self.state = state

    def step(self):
        """Check the next successful logins. Returns True if there are more."""
        self.client.indices.refresh(index=self.events)
        settings = self.client.indices.get_settings(index=self.events)
        # A new events index, or a location database that was not there before,
        # means starting again. Alerts that exist already are not made twice.
        index_uuid = settings[self.events]["settings"]["index"]["uuid"]
        fingerprint = f"{index_uuid} {self.locator.has_database}"
        position = -1
        try:
            saved = self.client.get(index=self.state, id="logins")["_source"]
            if saved["fingerprint"] == fingerprint:
                position = saved["position"]
        except NotFoundError:
            pass

        # OpenSearch numbers events in the order it stores them, so following that
        # number also catches logs that arrive late.
        logins = self._logins(
            [{"range": {"_seq_no": {"gt": position}}}], PAGE, [{"_seq_no": "asc"}]
        )["hits"]["hits"]
        if not logins:
            return False
        for login in logins:
            self._check(_read(login))
        position = logins[-1]["sort"][0]
        self.client.index(
            index=self.state,
            id="logins",
            body={"fingerprint": fingerprint, "position": position},
        )
        return len(logins) == PAGE

    def _check(self, login):
        place = self.locator.locate(login["src_ip"])
        if not place:
            return
        time = login["time"]
        result = self._logins(
            [
                {"term": {"user": login["user"]}},
                _range("timestamp", gte=time - HISTORY_DAYS * 24 * HOUR),
                # Logs often have no fractions of a second. The order in which they
                # were stored decides between two logins at the same time.
                _any(
                    _range("timestamp", lt=time),
                    {
                        "bool": {
                            "filter": [
                                _range("timestamp", gte=time, lte=time),
                                {"range": {"_seq_no": {"lt": login["number"]}}},
                            ]
                        }
                    },
                ),
            ],
            size=20,
            sort=[{"timestamp": "desc"}, {"_seq_no": "desc"}],
            aggs={"ips": {"terms": {"field": "src_ip", "size": 1000}}},
        )
        buckets = result["aggregations"]["ips"]["buckets"]
        places = [self.locator.locate(bucket["key"]) for bucket in buckets]
        countries = {found["country_code"] for found in places if found}
        # The first known country of an account has nothing to be compared with.
        if countries and place["country_code"] not in countries:
            self._save(NEW_COUNTRY, [login], [place])

        for hit in result["hits"]["hits"]:
            previous = _read(hit)
            before = self.locator.locate(previous["src_ip"])
            if not before:
                continue
            if "location" in place and "location" in before:
                distance = distance_km(before, place)
                hours = (time - previous["time"]) / HOUR
                if distance > MIN_KM and distance > MAX_KMH * hours:
                    self._save(IMPOSSIBLE_TRAVEL, [login, previous], [place, before])
            break

    def _save(self, rule, logins, places):
        """Create an alert, once a day for the same account and countries."""
        user = logins[0]["user"]
        group = _hash([user, sorted(place["country_code"] for place in places)])
        times = [login["time"] for login in logins]
        alert = rule | {
            "group_key": group,
            "first_seen": _iso(min(times)),
            "last_seen": _iso(max(times)),
            "created_at": datetime.now(timezone.utc).isoformat(),
            "event_count": len(logins),
            "event_ids": [login["id"] for login in logins],
            "host": _unique(login["host"] for login in logins),
            "src_ip": _unique(login["src_ip"] for login in logins),
            "user": [user],
            "target_user": [],
        }
        day = _iso(max(times))[:10]
        try:
            self.client.create(
                index=self.alerts,
                id=_hash([rule["rule_id"], group, day]),
                body=alert,
                params={"refresh": "true"},
            )
            log.info("New %s alert: %s", rule["level"], rule["title"])
        except ConflictError:
            pass

    def _logins(self, filters, size, sort, aggs=None):
        filters = [
            {"term": {"event_type": "login_success"}},
            {"exists": {"field": "user"}},
            {"exists": {"field": "src_ip"}},
            *filters,
        ]
        body = {
            "query": {"bool": {"filter": filters}},
            "size": size,
            "sort": sort,
            "seq_no_primary_term": True,
            "_source": False,
            "docvalue_fields": [
                {"field": "timestamp", "format": "epoch_millis"},
                "user",
                "src_ip",
                "host",
            ],
        }
        if aggs:
            body["aggs"] = aggs
        return self.client.search(index=self.events, body=body)


def _read(hit):
    fields = hit["fields"]
    return {
        "id": hit["_id"],
        "number": hit["_seq_no"],
        "time": int(fields["timestamp"][0]),
        "user": fields["user"][0],
        "src_ip": fields["src_ip"][0],
        "host": fields["host"][0],
    }


def _range(field, **limits):
    return {"range": {field: limits | {"format": "epoch_millis"}}}


def _any(*queries):
    return {"bool": {"should": queries, "minimum_should_match": 1}}


def _unique(values):
    return list(dict.fromkeys(values))


def _iso(millis):
    return datetime.fromtimestamp(millis / 1000, timezone.utc).isoformat()


def _hash(value):
    return hashlib.sha256(json.dumps(value).encode()).hexdigest()
