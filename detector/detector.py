"""Run the rules against stored events and save alerts."""

import hashlib
import json
import logging
from datetime import datetime, timezone

from opensearchpy import helpers
from opensearchpy.exceptions import NotFoundError, RequestError

from rules import RuleError

log = logging.getLogger("detector")

EVENTS = "events"
ALERTS = "alerts"
STATE = "detector-state"

PAGE = 1000
# How many events are listed in an alert as examples.
EXAMPLES = 10
# What an alert says about who and what was involved.
INVOLVED = ("host", "src_ip", "user", "target_user")

KEYWORD = {"type": "keyword", "ignore_above": 1024}
ALERT_MAPPING = {
    "dynamic": "strict",
    "properties": {
        "rule_id": KEYWORD,
        "title": KEYWORD,
        "description": {"type": "text"},
        "level": KEYWORD,
        "mitre_tactics": KEYWORD,
        "mitre_techniques": KEYWORD,
        "group_key": KEYWORD,  # Same rule and same group: possibly the same attack
        "first_seen": {"type": "date"},
        "last_seen": {"type": "date"},
        "created_at": {"type": "date"},
        "event_count": {"type": "long"},
        "event_ids": KEYWORD,
        "host": KEYWORD,
        "src_ip": {"type": "ip"},
        "user": KEYWORD,
        "target_user": KEYWORD,
    },
}
STATE_MAPPING = {
    "dynamic": "strict",
    "properties": {"fingerprint": KEYWORD, "position": {"type": "long"}},
}


def find_bursts(times, threshold, window):
    """Return (start, end) of every period with enough events close together.

    The window slides, so an attack is found wherever it starts. Periods with less
    than one window of quiet between them belong to the same attack.
    """
    times = sorted(times)
    bursts = []
    for start, end in zip(times, times[threshold - 1 :]):
        if end - start > window:
            continue
        if bursts and start - bursts[-1][1] <= window:
            bursts[-1] = (bursts[-1][0], end)
        else:
            bursts.append((start, end))
    return bursts


class Detector:
    def __init__(self, client, rules, events=EVENTS, alerts=ALERTS, state=STATE):
        self.client = client
        self.rules = rules
        self.events = events
        self.alerts = alerts
        self.state = state
        self.prepared = False

    def prepare(self):
        """Create the indexes and check the rules. Returns False if it is too early."""
        try:
            mapping = self.client.indices.get_mapping(index=self.events)
        except NotFoundError:
            return False  # The parser has not started yet.
        known = mapping[self.events]["mappings"]["properties"]
        for rule in self.rules:
            # A search for a misspelled field finds nothing and gives no error.
            if unknown := rule.fields - known.keys():
                raise RuleError(f"{rule.title}: unknown fields {sorted(unknown)}")
        for index, properties in ((self.alerts, ALERT_MAPPING), (self.state, STATE_MAPPING)):
            try:
                self.client.indices.create(
                    index=index,
                    body={
                        "settings": {"number_of_shards": 1, "number_of_replicas": 0},
                        "mappings": properties,
                    },
                )
            except RequestError as error:
                if error.error != "resource_already_exists_exception":
                    raise
                self.client.indices.put_mapping(index=index, body=properties)
        return True

    def step(self):
        """Check all events that are new since the last time, with every rule."""
        if not self.prepared:
            self.prepared = self.prepare()
            if not self.prepared:
                log.info("Waiting for the parser to store the first events")
                return
        # OpenSearch numbers events in the order it stores them. Following that number
        # instead of the clock also catches old logs that arrive late.
        self.client.indices.refresh(index=self.events)
        settings = self.client.indices.get_settings(index=self.events)
        index_uuid = settings[self.events]["settings"]["index"]["uuid"]
        latest = self._search(self.events, [], size=1, sort=[{"_seq_no": "desc"}])
        newest = latest[0]["sort"][0] if latest else -1
        for rule in self.rules:
            try:
                while self._check_page(rule, newest, index_uuid):
                    pass
            except RequestError as error:
                # One bad rule must not stop the others.
                log.error("OpenSearch refused rule %r: %s", rule.title, error)

    def _check_page(self, rule, newest, index_uuid):
        """Check the next events with one rule. Returns True if there are more."""
        # A changed rule, or a new events index, starts again from the first event.
        content = [rule.query, rule.group_by, rule.threshold, rule.window, index_uuid]
        fingerprint = _hash(content)
        position = -1
        try:
            saved = self.client.get(index=self.state, id=rule.id)["_source"]
            if saved["fingerprint"] == fingerprint:
                position = saved["position"]
        except NotFoundError:
            pass
        if position >= newest:
            return False

        hits = self._search(
            self.events,
            [_matches(rule), {"range": {"_seq_no": {"gt": position, "lte": newest}}}],
            size=PAGE,
            sort=[{"_seq_no": "asc"}],
            docvalue_fields=[_millis("timestamp"), *rule.group_by],
        )
        groups = {}
        for hit in hits:
            # Values that are missing, or too long to be searched, are left out here.
            found = hit["fields"]
            group = tuple(found.get(field, [None])[0] for field in rule.group_by)
            if rule.counts and None in group:
                continue  # Events from unknown sources cannot be counted together.
            groups.setdefault(group, []).append(_time(hit, "timestamp"))
        for group, times in groups.items():
            self._check_group(rule, dict(zip(rule.group_by, group)), times)

        more = len(hits) == PAGE
        # Saved last. If anything stops before this, the same events are checked again,
        # which updates the same alerts and does not add new ones.
        position = hits[-1]["sort"][0] if more else newest
        self.client.index(
            index=self.state,
            id=rule.id,
            body={"fingerprint": fingerprint, "position": position},
        )
        return more

    def _check_group(self, rule, group, times):
        window = rule.window * 1000
        # Split at quiet periods, so old and recent events are looked at separately.
        for start, end in find_bursts(times, 1, window):
            if not rule.counts:
                self._save_alert(rule, group, start, end)
                continue
            # The new events may complete a series that began before them.
            nearby = helpers.scan(
                self.client,
                index=self.events,
                query={
                    "query": _all(_members(rule, group, start - window, end + window)),
                    "_source": False,
                    "docvalue_fields": [_millis("timestamp")],
                },
                size=PAGE,
            )
            nearby = [_time(hit, "timestamp") for hit in nearby]
            for burst in find_bursts(nearby, rule.threshold, window):
                self._save_alert(rule, group, *burst)

    def _save_alert(self, rule, group, first, last):
        """Create an alert, or extend the one that already covers this attack."""
        window = rule.window * 1000
        group_key = _hash(group)
        existing = self._search(
            self.alerts,
            [
                {"term": {"rule_id": rule.id}},
                {"term": {"group_key": group_key}},
                _between("first_seen", None, last + window),
                _between("last_seen", first - window, None),
            ],
            size=1,
            sort=[{"first_seen": "asc"}],
            docvalue_fields=[_millis("first_seen"), _millis("last_seen")],
        )
        if existing:
            alert_id = existing[0]["_id"]
            first = min(first, _time(existing[0], "first_seen"))
            last = max(last, _time(existing[0], "last_seen"))
        else:
            alert_id = _hash([rule.id, group_key, first])

        # Counted again each time instead of adding up, so repeats cannot inflate it.
        result = self.client.search(
            index=self.events,
            body={
                "query": _all(_members(rule, group, first, last)),
                "size": EXAMPLES,
                "sort": [{"timestamp": "asc"}, {"_seq_no": "asc"}],
                "_source": False,
                "track_total_hits": True,
                "aggs": {f: {"terms": {"field": f, "size": 20}} for f in INVOLVED},
            },
        )
        alert = {
            "rule_id": rule.id,
            "title": rule.title,
            "description": rule.description,
            "level": rule.level,
            "mitre_tactics": rule.tactics,
            "mitre_techniques": rule.techniques,
            "group_key": group_key,
            "first_seen": _iso(first),
            "last_seen": _iso(last),
            "event_count": result["hits"]["total"]["value"],
            "event_ids": [hit["_id"] for hit in result["hits"]["hits"]],
        }
        for field in INVOLVED:
            buckets = result["aggregations"][field]["buckets"]
            alert[field] = [bucket["key"] for bucket in buckets]
        now = datetime.now(timezone.utc).isoformat()
        # An update leaves fields that other parts add to the alert alone.
        self.client.update(
            index=self.alerts,
            id=alert_id,
            body={"doc": alert, "upsert": alert | {"created_at": now}},
            # The enricher may be adding to the same alert.
            params={"refresh": "true", "retry_on_conflict": 3},
        )
        if not existing:
            log.info("New %s alert: %s", rule.level, rule.title)

    def list_alerts(self, limit=50):
        """Return the number of alerts, and the latest ones with the oldest first."""
        try:
            self.client.indices.refresh(index=self.alerts)
        except NotFoundError:
            return 0, []
        total = self.client.count(index=self.alerts)["count"]
        hits = self._search(self.alerts, [], size=limit, sort=[{"first_seen": "desc"}])
        return total, [hit["_source"] for hit in reversed(hits)]

    def _search(self, index, filters, **options):
        body = {"query": _all(filters), **options}
        return self.client.search(index=index, body=body)["hits"]["hits"]


# Pieces of OpenSearch queries


def _all(filters):
    return {"bool": {"filter": filters}}


def _matches(rule):
    return {"query_string": {"query": rule.query, "analyze_wildcard": True}}


def _members(rule, group, start, end):
    """Events that match the rule, belong to the group and happened in this period."""
    filters = [_matches(rule), _between("timestamp", start, end)]
    for field, value in group.items():
        if value is None:
            filters.append({"bool": {"must_not": {"exists": {"field": field}}}})
        else:
            filters.append({"term": {field: value}})
    return filters


def _between(field, start, end):
    limits = {"gte": start, "lte": end, "format": "epoch_millis"}
    return {"range": {field: {k: v for k, v in limits.items() if v is not None}}}


def _millis(field):
    return {"field": field, "format": "epoch_millis"}


def _time(hit, field):
    return int(hit["fields"][field][0])


def _iso(millis):
    return datetime.fromtimestamp(millis / 1000, timezone.utc).isoformat()


def _hash(value):
    return hashlib.sha256(json.dumps(value).encode()).hexdigest()
