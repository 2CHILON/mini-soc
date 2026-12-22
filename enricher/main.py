"""MiniSOC enricher: adds locations and threat intelligence to alerts, and emails them."""

import argparse
import logging
import os
import signal
import sys
import threading

from opensearchpy import OpenSearch
from opensearchpy.exceptions import AuthenticationException, OpenSearchException

from enricher import Enricher
from geo import Locator, describe
from intel import AbuseIPDB, Intel, VirusTotal, is_public
from logins import LoginChecker
from notify import LEVELS, Mailer

log = logging.getLogger("enricher")

CHECK_SECONDS = 5
MAX_WAIT_SECONDS = 60


def setting(name, default=""):
    return os.environ.get(name, "").strip() or default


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


def make_locator():
    return Locator(
        setting("DATA_FOLDER", "/data"),
        setting("MAXMIND_ACCOUNT_ID"),
        setting("MAXMIND_LICENSE_KEY"),
    )


def make_services():
    keys = ((AbuseIPDB, "ABUSEIPDB_API_KEY"), (VirusTotal, "VIRUSTOTAL_API_KEY"))
    return [service(setting(key)) for service, key in keys if setting(key)]


def make_mailer():
    port = setting("SMTP_PORT", "587")
    if not port.isdecimal():
        sys.exit("SMTP_PORT in .env must be a number")
    return Mailer(
        setting("SMTP_HOST", "smtp.gmail.com"),
        int(port),
        setting("SMTP_USER"),
        setting("SMTP_PASSWORD"),
        setting("ALERT_EMAIL_TO"),
    )


def run(enricher, stop):
    """Handle new alerts until told to stop, waiting longer after each failure."""
    wait = CHECK_SECONDS
    while not stop.is_set():
        try:
            more = enricher.step()
            wait = CHECK_SECONDS
            if more:
                continue
        except AuthenticationException:
            raise
        except OpenSearchException as error:
            wait = min(wait * 2, MAX_WAIT_SECONDS)
            log.warning("Could not handle alerts, retrying in %ds: %s", wait, error)
        stop.wait(wait)


def look_up(ip, locator, services):
    """Show what is known about one address, to check that the keys work."""
    try:
        public = is_public(ip)
    except ValueError:
        sys.exit(f"{ip!r} is not an IP address")
    locator.refresh()
    place = locator.locate(ip)
    if place:
        print(f"Location: {describe(place)}")
    elif locator.has_database:
        print("Location: not known")
    else:
        print("Location: no database, set MAXMIND_ACCOUNT_ID and MAXMIND_LICENSE_KEY")
    if not public:
        print("Threat intelligence: not asked, this is not a public address")
        return
    if not services:
        print("Threat intelligence: no keys set in .env")
    for service in services:
        found = service.check(ip)
        if found is not None:
            text = ", ".join(f"{name} {value}" for name, value in found.items())
            print(f"{service.name}: {text or 'not known'}")


def main():
    options = argparse.ArgumentParser(description=__doc__)
    choice = options.add_mutually_exclusive_group()
    choice.add_argument("--lookup", metavar="IP", help="show what is known about an address")
    choice.add_argument("--test-email", action="store_true", help="send a test email")
    args = options.parse_args()
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s"
    )
    # This library logs every request, which hides our own messages.
    logging.getLogger("opensearch").setLevel(logging.ERROR)

    locator, services, mailer = make_locator(), make_services(), make_mailer()
    if args.lookup:
        look_up(args.lookup, locator, services)
        return
    if args.test_email:
        if not mailer.configured:
            sys.exit("Set SMTP_USER and SMTP_PASSWORD in .env first")
        if not mailer.send("[MiniSOC] Test", "Email alerts from MiniSOC work.\n"):
            sys.exit(1)
        print(f"Sent to {mailer.to}")
        return

    level = setting("ALERT_EMAIL_LEVEL", "medium").lower()
    if level not in LEVELS:
        sys.exit(f"ALERT_EMAIL_LEVEL in .env must be one of: {', '.join(LEVELS)}")
    log.info("GeoLite2 locations: %s", "on" if all(locator.login) else "off, no key")
    log.info("Threat intelligence: %s", ", ".join(s.name for s in services) or "off, no key")
    log.info("Email: %s", f"{level} and above" if mailer.configured else "off, no password")

    stop = threading.Event()
    for name in (signal.SIGTERM, signal.SIGINT):
        signal.signal(name, lambda *_: stop.set())
    client = connect_opensearch()
    logins = LoginChecker(client, locator, "events", "alerts", "enricher-state")
    intel = Intel(client, services, "ip-intel")
    try:
        run(Enricher(client, locator, logins, intel, mailer, level), stop)
        log.info("Stopped")
    except AuthenticationException:
        sys.exit(
            "OpenSearch rejected the password. It keeps the one from its first "
            "start, even if OPENSEARCH_INITIAL_ADMIN_PASSWORD in .env changed."
        )


if __name__ == "__main__":
    main()
