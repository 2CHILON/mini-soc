"""Send raw log entries to Redis and remember how far each file has been read."""

import hashlib
import json
from datetime import datetime, timezone

# The parser reads this stream.
STREAM = "logs:raw"
# One saved position per watched file.
POSITIONS = "agent:positions"


class Shipper:
    def __init__(self, redis):
        self.redis = redis

    def position(self, source, path):
        saved = self.redis.hget(POSITIONS, _position_key(source, path))
        return json.loads(saved) if saved else {}

    def ship(self, source, path, batch):
        """Store the entries and the new position together, or neither.

        If the agent or Redis stops at any point, the next run continues from the
        last stored position, so no entry is lost or queued twice.
        """
        collected_at = datetime.now(timezone.utc).isoformat()
        with self.redis.pipeline(transaction=True) as transaction:
            for entry in batch.entries:
                transaction.xadd(
                    STREAM,
                    {
                        "event_id": event_id(source["host"], entry),
                        "source_type": source["type"],
                        "host": source["host"],
                        "path": path,
                        "collected_at": collected_at,
                        "raw": entry.raw,
                    },
                )
            transaction.hset(
                POSITIONS, _position_key(source, path), json.dumps(batch.position)
            )
            transaction.execute()


def event_id(host, entry):
    """The same entry always gets the same ID, so later steps can drop repeats."""
    parts = json.dumps([host, entry.location, entry.raw])
    return hashlib.sha256(parts.encode()).hexdigest()


def _position_key(source, path):
    return f"{source['host']}:{path}"
