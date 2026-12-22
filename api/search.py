"""Read alerts and events from OpenSearch, and change the status of alerts."""

from datetime import datetime, timezone

# Added to the alerts of the detector. An alert without a status is open.
STATUS_FIELDS = {"status": {"type": "keyword"}, "status_at": {"type": "date"}}

TIMELINE_BARS = 30
TOP_SOURCES = 50


class Search:
    def __init__(self, client, events="events", alerts="alerts"):
        self.client = client
        self.events = events
        self.alerts = alerts

    def list_alerts(self, wanted):
        filters = _alerts_between(wanted)
        if wanted.level:
            filters.append({"term": {"level": wanted.level}})
        if wanted.status == "open":
            filters.append({"bool": {"must_not": {"terms": {"status": ["investigating", "closed"]}}}})
        elif wanted.status:
            filters.append({"term": {"status": wanted.status}})
        if wanted.ip:
            filters.append({"term": {"src_ip": str(wanted.ip)}})
        return self._page(self.alerts, filters, wanted, "last_seen")

    def list_events(self, wanted):
        filters = _between("timestamp", "timestamp", wanted)
        for field in ("event_type", "host", "user"):
            if value := getattr(wanted, field):
                filters.append({"term": {field: value}})
        if wanted.ip:
            filters.append({"term": {"src_ip": str(wanted.ip)}})
        if wanted.text:
            filters.append({"match": {"raw": {"query": wanted.text, "operator": "and"}}})
        return self._page(self.events, filters, wanted, "timestamp")

    def get_alert(self, alert_id):
        """Return an alert with its example events. Raises NotFoundError."""
        hit = self.client.get(index=self.alerts, id=alert_id)
        found = []
        if event_ids := hit["_source"]["event_ids"]:
            found = self.client.mget(index=self.events, body={"ids": event_ids})["docs"]
        return _read(hit) | {"events": [_read(event) for event in found if event.get("found")]}

    def set_status(self, alert_id, status):
        """Change the status of an alert. Raises NotFoundError."""
        # The fields may be missing if the alerts were deleted and made again.
        self.client.indices.put_mapping(index=self.alerts, body={"properties": STATUS_FIELDS})
        now = datetime.now(timezone.utc).isoformat()
        self.client.update(
            index=self.alerts,
            id=alert_id,
            body={"doc": {"status": status, "status_at": now}},
            # The detector or enricher may be adding to the same alert.
            params={"refresh": "true", "retry_on_conflict": 3},
        )

    def stats(self, period):
        """Count everything the dashboard shows on its first page."""
        events_total, events = self._count(
            self.events,
            _between("timestamp", "timestamp", period),
            {"types": _terms("event_type")},
        )
        alerts_total, alerts = self._count(
            self.alerts,
            _alerts_between(period),
            {
                "levels": _terms("level"),
                "statuses": _terms("status", missing="open"),
                "rules": _terms("title"),
                "techniques": _terms("mitre_techniques"),
                "timeline": {
                    "auto_date_histogram": {"field": "first_seen", "buckets": TIMELINE_BARS},
                    "aggs": {"levels": _terms("level")},
                },
                "sources": _terms("src_ip", size=TOP_SOURCES)
                | {
                    "aggs": {
                        "enriched": {
                            "filter": {"exists": {"field": "enriched_at"}},
                            "aggs": {
                                "latest": {
                                    "top_hits": {
                                        "size": 1,
                                        "sort": [{"last_seen": "desc"}],
                                        "_source": ["sources"],
                                    }
                                }
                            },
                        }
                    }
                },
            },
        )
        return {
            "events": events_total,
            "alerts": alerts_total,
            "event_types": _counts(events.get("types")),
            "levels": _counts(alerts.get("levels")),
            "statuses": _counts(alerts.get("statuses")),
            "rules": _counts(alerts.get("rules")),
            "techniques": _counts(alerts.get("techniques")),
            "timeline": [
                {"start": bar["key_as_string"], "levels": _counts(bar["levels"])}
                for bar in _buckets(alerts.get("timeline"))
            ],
            "sources": [_top_source(bucket) for bucket in _buckets(alerts.get("sources"))],
        }

    def _page(self, index, filters, wanted, newest_by):
        result = self._search(
            index,
            filters,
            size=wanted.limit,
            # The second field keeps the order the same between pages.
            sort=[{newest_by: "desc"}, {"_seq_no": "desc"}],
            **{"from": wanted.offset},
        )
        hits = result["hits"]
        return {"total": hits["total"]["value"], "items": [_read(hit) for hit in hits["hits"]]}

    def _count(self, index, filters, aggs):
        result = self._search(index, filters, size=0, aggs=aggs)
        return result["hits"]["total"]["value"], result.get("aggregations", {})

    def _search(self, index, filters, **options):
        body = {"query": {"bool": {"filter": filters}}, "track_total_hits": True, **options}
        # Before the first log arrives there is no index, which means no results.
        return self.client.search(index=index, body=body, params={"ignore_unavailable": "true"})


def _read(hit):
    return hit["_source"] | {"id": hit["_id"]}


def _between(first, last, period):
    """Things that were going on in the period, even if they began before it."""
    filters = []
    if period.since:
        filters.append({"range": {last: {"gte": period.since.isoformat()}}})
    if period.until:
        filters.append({"range": {first: {"lte": period.until.isoformat()}}})
    return filters


def _alerts_between(period):
    return _between("first_seen", "last_seen", period)


def _terms(field, size=20, **options):
    return {"terms": {"field": field, "size": size, **options}}


def _buckets(agg):
    return agg["buckets"] if agg else []


def _counts(agg):
    return {bucket["key"]: bucket["doc_count"] for bucket in _buckets(agg)}


def _top_source(bucket):
    """An address with its number of alerts, and what the newest one says about it."""
    ip = bucket["key"]
    known = {}
    for hit in bucket["enriched"]["latest"]["hits"]["hits"]:
        known = next((s for s in hit["_source"].get("sources", []) if s["ip"] == ip), {})
    return known | {"ip": ip, "alerts": bucket["doc_count"]}
