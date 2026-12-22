"""Save events in OpenSearch."""

from opensearchpy import OpenSearch, helpers
from opensearchpy.exceptions import RequestError

INDEX = "events"

# keyword: exact values, for filtering and counting. Longer ones are not searchable.
KEYWORD = {"type": "keyword", "ignore_above": 1024}
# The same, but searches ignore upper and lower case. OpenSearch's "wildcard" type
# looks made for this, but it misses text in the kind of search Sigma rules use.
ANY_CASE = {"type": "keyword", "normalizer": "lowercase", "ignore_above": 8191}

# The common format. "strict" makes OpenSearch refuse fields that are not listed.
MAPPING = {
    "dynamic": "strict",
    "properties": {
        "timestamp": {"type": "date"},  # When it happened, in UTC
        "collected_at": {"type": "date"},
        "host": KEYWORD,
        "source_type": KEYWORD,
        "event_type": KEYWORD,
        "user": KEYWORD,  # Who did it, or who tried to log in
        "target_user": KEYWORD,  # The account that was changed or used
        "group": KEYWORD,
        "group_sid": KEYWORD,
        "src_ip": {"type": "ip"},
        "program": KEYWORD,
        "auth_method": KEYWORD,
        "command": ANY_CASE,
        "http_method": KEYWORD,
        "http_status": {"type": "integer"},
        "response_bytes": {"type": "long"},
        "url": ANY_CASE,
        "url_decoded": ANY_CASE,
        "referrer": ANY_CASE,
        "user_agent": ANY_CASE,
        "windows_event_id": {"type": "integer"},
        "logon_type": {"type": "integer"},
        "parse_error": KEYWORD,
        "path": KEYWORD,
        "raw": {"type": "text"},
    },
}


class StoreBusy(Exception):
    """OpenSearch could not take some events now, but may do so later."""


class EventStore:
    def __init__(self, client: OpenSearch, index=INDEX):
        self.client = client
        self.index = index

    def prepare(self):
        """Create the index, or add new fields to an existing one."""
        try:
            self.client.indices.create(
                index=self.index,
                body={
                    # One small server: no copies, and one part is enough.
                    "settings": {"number_of_shards": 1, "number_of_replicas": 0},
                    "mappings": MAPPING,
                },
            )
        except RequestError as error:
            if error.error != "resource_already_exists_exception":
                raise
            self.client.indices.put_mapping(index=self.index, body=MAPPING)

    def save(self, events):
        """Save (event ID, event) pairs. Returns {event ID: reason} for refused ones.

        "create" never overwrites, so an event that arrives twice is stored once.
        """
        actions = [
            {"_op_type": "create", "_index": self.index, "_id": event_id} | event
            for event_id, event in events
        ]
        refused = {}
        busy = None
        for ok, result in helpers.streaming_bulk(
            self.client,
            actions,
            max_chunk_bytes=10 * 1024 * 1024,
            raise_on_error=False,
        ):
            result = result["create"]
            if ok or result["status"] == 409:  # 409: already stored
                continue
            if result["status"] == 400:
                refused[result["_id"]] = str(result["error"])
            else:
                busy = result["error"]
        if busy:
            raise StoreBusy(str(busy))
        return refused

    def summary(self):
        """Return the total, the count per event type and the count per attacker."""
        self.client.indices.refresh(index=self.index)
        result = self.client.search(
            index=self.index,
            body={
                "size": 0,
                "track_total_hits": True,
                "aggs": {
                    "types": {"terms": {"field": "event_type", "size": 50}},
                    "failed": {
                        "filter": {"term": {"event_type": "login_failed"}},
                        "aggs": {"ips": {"terms": {"field": "src_ip", "size": 5}}},
                    },
                },
            },
        )

        def counts(buckets):
            return {b.get("key_as_string", b["key"]): b["doc_count"] for b in buckets}

        found = result["aggregations"]
        return (
            result["hits"]["total"]["value"],
            counts(found["types"]["buckets"]),
            counts(found["failed"]["ips"]["buckets"]),
        )
