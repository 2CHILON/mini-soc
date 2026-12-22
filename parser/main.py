"""MiniSOC parser: turns raw logs from Redis into events in OpenSearch."""

import argparse
import logging
import os
import signal
import sys
import threading
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from opensearchpy import OpenSearch
from opensearchpy.exceptions import AuthenticationException, OpenSearchException
from redis import Redis
from redis.exceptions import AuthenticationError, RedisError

from normalizer import to_events
from store import EventStore, StoreBusy

log = logging.getLogger("parser")

# The agent writes to this stream.
STREAM = "logs:raw"
# Logs that OpenSearch refused, kept so they can be looked at.
FAILED = "logs:failed"
MAX_FAILED = 1000

BATCH = 200
BLOCK_MS = 2000
MAX_WAIT_SECONDS = 60


def connect_redis():
    return Redis(
        host=os.environ.get("REDIS_HOST", "localhost"),
        port=int(os.environ.get("REDIS_PORT", "6379")),
        db=int(os.environ.get("REDIS_DB", "0")),
        password=os.environ.get("REDIS_PASSWORD") or None,
        decode_responses=True,
        socket_timeout=10,
        socket_connect_timeout=5,
    )


def connect_opensearch():
    return OpenSearch(
        os.environ.get("OPENSEARCH_URL", "https://localhost:9200"),
        http_auth=("admin", os.environ.get("OPENSEARCH_PASSWORD", "")),
        # The demo certificate is the same in every OpenSearch download, so
        # checking it would prove nothing. Use a real one before going online.
        verify_certs=False,
        ssl_show_warn=False,
        timeout=30,
    )


class Parser:
    def __init__(self, redis, store, syslog_zone):
        self.redis = redis
        self.store = store
        self.syslog_zone = syslog_zone
        self.prepared = False

    def step(self):
        """Process one batch, waiting briefly for new logs. Returns its size.

        Entries leave Redis only after OpenSearch has stored them. If anything
        stops in between, they are read again and OpenSearch ignores the repeats.
        """
        if not self.prepared:
            self.store.prepare()
            self.prepared = True
        # Finished entries are deleted, so reading from 0 gives the oldest
        # entries that still need work.
        reply = self.redis.xread({STREAM: "0"}, count=BATCH, block=BLOCK_MS)
        if not reply:
            return 0
        [(_, entries)] = reply

        events = []
        origin = {}
        for entry_id, fields in entries:
            for event_id, event in to_events(fields, self.syslog_zone):
                events.append((event_id, event))
                origin[event_id] = fields
        refused = self.store.save(events)

        with self.redis.pipeline(transaction=True) as transaction:
            for event_id, reason in refused.items():
                log.error("OpenSearch refused event %s: %s", event_id, reason)
                failed = origin[event_id] | {"reason": reason}
                transaction.xadd(FAILED, failed, maxlen=MAX_FAILED)
            transaction.xdel(STREAM, *[entry_id for entry_id, _ in entries])
            transaction.execute()
        log.info("Processed %d logs into %d events", len(entries), len(events))
        return len(entries)


def run(parser, stop):
    """Process logs until told to stop, waiting longer after each failure."""
    wait = 1
    while not stop.is_set():
        try:
            parser.step()
            wait = 1
        except (AuthenticationError, AuthenticationException):
            raise
        except (RedisError, OpenSearchException, StoreBusy) as error:
            wait = min(wait * 2, MAX_WAIT_SECONDS)
            log.warning("Could not process logs, retrying in %ds: %s", wait, error)
            stop.wait(wait)


def print_summary(store):
    total, types, attackers = store.summary()
    print(f"{total} events")
    for name, count in types.items():
        print(f"  {name:<20}{count:>6}")
    print("Failed logins by IP address")
    for ip, count in attackers.items():
        print(f"  {ip:<20}{count:>6}")


def main():
    options = argparse.ArgumentParser(description=__doc__)
    options.add_argument(
        "--summary", action="store_true", help="show what is stored, then exit"
    )
    args = options.parse_args()
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s"
    )
    # This library logs every request, which hides our own messages.
    logging.getLogger("opensearch").setLevel(logging.ERROR)

    stop = threading.Event()
    for name in (signal.SIGTERM, signal.SIGINT):
        signal.signal(name, lambda *_: stop.set())

    zone_name = os.environ.get("SYSLOG_TIMEZONE") or "UTC"
    try:
        zone = ZoneInfo(zone_name)
    except (ZoneInfoNotFoundError, ValueError):
        sys.exit(f"Unknown SYSLOG_TIMEZONE {zone_name!r}. Example: Africa/Nairobi")

    store = EventStore(connect_opensearch())
    try:
        if args.summary:
            print_summary(store)
            return
        log.info("Waiting for logs")
        run(Parser(connect_redis(), store, zone), stop)
        log.info("Stopped")
    except AuthenticationError:
        sys.exit("Redis rejected the password. Check REDIS_PASSWORD in .env")
    except AuthenticationException:
        sys.exit(
            "OpenSearch rejected the password. It keeps the one from its first "
            "start, even if OPENSEARCH_INITIAL_ADMIN_PASSWORD in .env changed."
        )
    except OpenSearchException as error:
        sys.exit(f"OpenSearch is not available: {error}")


if __name__ == "__main__":
    main()
