"""MiniSOC log agent: watches log files and sends new entries to Redis."""

import argparse
import glob
import logging
import os
import signal
import sys
import threading
import tomllib

from redis import Redis
from redis.backoff import NoBackoff
from redis.exceptions import AuthenticationError, RedisError
from redis.retry import Retry

from readers import UnreadableFile, read_new
from shipper import Shipper

log = logging.getLogger("agent")

SOURCE_TYPES = {"linux_auth", "web_access", "windows_event"}
POLL_SECONDS = 2
MAX_WAIT_SECONDS = 60


class ConfigError(Exception):
    pass


def load_sources(path):
    try:
        with open(path, "rb") as file:
            sources = tomllib.load(file).get("source", [])
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise ConfigError(f"Cannot read {path}: {error}") from error
    if not isinstance(sources, list) or not sources:
        raise ConfigError(f"{path} has no [[source]] entries")
    for number, source in enumerate(sources, 1):
        for field in ("type", "host", "path"):
            if not isinstance(source.get(field), str) or not source[field]:
                raise ConfigError(f"Source {number} in {path} needs a {field}")
        if source["type"] not in SOURCE_TYPES:
            raise ConfigError(
                f"Source {number} in {path} has unknown type {source['type']!r}. "
                f"Use one of: {', '.join(sorted(SOURCE_TYPES))}"
            )
    return sources


def connect():
    return Redis(
        host=os.environ.get("REDIS_HOST", "localhost"),
        port=int(os.environ.get("REDIS_PORT", "6379")),
        db=int(os.environ.get("REDIS_DB", "0")),
        password=os.environ.get("REDIS_PASSWORD") or None,
        decode_responses=True,
        socket_timeout=10,
        socket_connect_timeout=5,
        # The client must not resend a batch by itself: if only the reply was lost,
        # that would queue it twice. The next poll checks the saved position first.
        retry=Retry(NoBackoff(), 0),
    )


class Agent:
    def __init__(self, sources, shipper):
        self.sources = sources
        self.shipper = shipper
        self.problems = {}

    def poll(self):
        """Send everything new from every source. Returns how many entries were sent."""
        total = 0
        for source in self.sources:
            for path in sorted(glob.glob(source["path"])):
                if os.path.isfile(path):
                    total += self._poll_file(source, path)
        return total

    def _poll_file(self, source, path):
        sent = 0
        try:
            for batch in read_new(path, self.shipper.position(source, path)):
                self.shipper.ship(source, path, batch)
                sent += len(batch.entries)
            self.problems.pop(path, None)
        except (OSError, UnreadableFile) as error:
            # One bad file must not stop the others. It is tried again on every
            # poll, but the same problem is only logged once.
            if self.problems.get(path) != str(error):
                self.problems[path] = str(error)
                log.warning("Cannot read %s: %s", path, error)
        if sent:
            log.info("Sent %d entries from %s", sent, path)
        return sent


def run(agent, stop):
    """Poll until told to stop, waiting longer each time Redis is unavailable."""
    wait = POLL_SECONDS
    while not stop.is_set():
        try:
            agent.poll()
            wait = POLL_SECONDS
        except AuthenticationError:
            raise
        except RedisError as error:
            wait = min(wait * 2, MAX_WAIT_SECONDS)
            log.warning("Redis did not accept logs, retrying in %ds: %s", wait, error)
        stop.wait(wait)


def main():
    options = argparse.ArgumentParser(description=__doc__)
    options.add_argument("--config", default="sources.toml")
    options.add_argument(
        "--once", action="store_true", help="send what is there now, then exit"
    )
    args = options.parse_args()
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s"
    )

    stop = threading.Event()
    for name in (signal.SIGTERM, signal.SIGINT):
        signal.signal(name, lambda *_: stop.set())

    try:
        sources = load_sources(args.config)
        agent = Agent(sources, Shipper(connect()))
        if args.once:
            agent.poll()
        else:
            log.info("Watching %d sources", len(sources))
            run(agent, stop)
            log.info("Stopped")
    except ConfigError as error:
        sys.exit(str(error))
    except AuthenticationError:
        sys.exit("Redis rejected the password. Check REDIS_PASSWORD in .env")
    except RedisError as error:
        sys.exit(f"Redis is not available: {error}")


if __name__ == "__main__":
    main()
