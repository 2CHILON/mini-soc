"""MiniSOC detector: checks stored events with Sigma rules and saves alerts."""

import argparse
import logging
import os
import signal
import sys
import threading
from pathlib import Path

from opensearchpy import OpenSearch
from opensearchpy.exceptions import AuthenticationException, OpenSearchException

from detector import Detector
from rules import RuleError, load_rules

log = logging.getLogger("detector")

RULES = Path(__file__).parent / "rules"
CHECK_SECONDS = 5
MAX_WAIT_SECONDS = 60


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


def run(detector, stop):
    """Check for new events until told to stop, waiting longer after each failure."""
    wait = CHECK_SECONDS
    while not stop.is_set():
        try:
            detector.step()
            wait = CHECK_SECONDS
        except AuthenticationException:
            raise
        except OpenSearchException as error:
            wait = min(wait * 2, MAX_WAIT_SECONDS)
            log.warning("Could not check events, retrying in %ds: %s", wait, error)
        stop.wait(wait)


def print_alerts(detector):
    total, alerts = detector.list_alerts()
    print(f"{total} alerts")
    for alert in alerts:
        # The enricher adds the country of each address a few seconds later.
        countries = {s["ip"]: s.get("country") for s in alert.get("sources", [])}
        who = [
            f"{ip} ({countries[ip]})" if countries.get(ip) else ip
            for ip in alert["src_ip"]
        ] or alert["target_user"]
        columns = (
            alert["first_seen"][:19].replace("T", " "),
            f"{alert['level']:<8}",
            f"{alert['title']:<26}",
            f"{', '.join(alert['mitre_techniques']):<10}",
            f"{alert['event_count']:>5}x",
            ", ".join(who),
        )
        # Names come from logs, so attackers can put terminal commands in them.
        line = "  ".join(columns)
        print("".join(c if c.isprintable() else "?" for c in line))


def main():
    options = argparse.ArgumentParser(description=__doc__)
    options.add_argument(
        "--alerts", action="store_true", help="show the latest alerts, then exit"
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

    try:
        if args.alerts:
            print_alerts(Detector(connect_opensearch(), []))
            return
        rules = load_rules(RULES)
        log.info("Loaded %d rules", len(rules))
        run(Detector(connect_opensearch(), rules), stop)
        log.info("Stopped")
    except RuleError as error:
        sys.exit(f"Problem in a rule: {error}")
    except AuthenticationException:
        sys.exit(
            "OpenSearch rejected the password. It keeps the one from its first "
            "start, even if OPENSEARCH_INITIAL_ADMIN_PASSWORD in .env changed."
        )
    except OpenSearchException as error:
        sys.exit(f"OpenSearch is not available: {error}")


if __name__ == "__main__":
    main()
