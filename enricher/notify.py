"""Send new alerts by email."""

import logging
import smtplib
import ssl
import time
from email.message import EmailMessage

from geo import describe

log = logging.getLogger("enricher.notify")

LEVELS = ("low", "medium", "high", "critical")
# The first alert is sent at once. More that follow quickly share the next email,
# so an attack cannot fill the inbox or use up the daily limit of the account.
SECONDS_BETWEEN = 300
RETRY_SECONDS = 300
WRONG_PASSWORD_SECONDS = 3600
# The most alerts described in one email. The rest are only counted.
MAX_SHOWN = 20


class Mailer:
    def __init__(self, host, port, user, password, to="", context=None):
        self.host = host
        self.port = port
        self.user = user
        # Google shows app passwords with spaces that are not part of them.
        self.password = password.replace(" ", "") if host == "smtp.gmail.com" else password
        self.to = to or user
        self.context = context or ssl.create_default_context()
        self.next_at = 0

    @property
    def configured(self):
        return bool(self.user and self.password)

    @property
    def ready(self):
        return self.configured and time.time() >= self.next_at

    def send(self, subject, text):
        """Returns True if the mail server accepted the email."""
        message = EmailMessage()
        message["Subject"] = _clean(subject)
        message["From"] = self.user
        message["To"] = self.to
        message.set_content(text)
        try:
            with smtplib.SMTP(self.host, self.port, timeout=20) as server:
                # Encrypt before sending the password, or stop if that fails.
                server.starttls(context=self.context)
                server.login(self.user, self.password)
                server.send_message(message)
        except smtplib.SMTPAuthenticationError:
            self.next_at = time.time() + WRONG_PASSWORD_SECONDS
            log.error("The mail server rejected SMTP_USER or SMTP_PASSWORD in .env")
            return False
        except (OSError, smtplib.SMTPException) as error:
            self.next_at = time.time() + RETRY_SECONDS
            log.error("Could not send email: %s", type(error).__name__)
            return False
        self.next_at = time.time() + SECONDS_BETWEEN
        return True


def compose(alerts):
    """Return the subject and text for new alerts, with the most serious first."""
    alerts = sorted(alerts, key=lambda alert: LEVELS.index(alert["level"]), reverse=True)
    worst = alerts[0]
    subject = f"[MiniSOC] {worst['level'].title()}: {worst['title']}"
    if len(alerts) > 1:
        subject += f" and {len(alerts) - 1} more"
    parts = [_describe_alert(alert) for alert in alerts[:MAX_SHOWN]]
    if len(alerts) > MAX_SHOWN:
        parts.append(f"{len(alerts) - MAX_SHOWN} more alerts are not shown.")
    return subject, "\n\n".join(parts) + "\n"


def _describe_alert(alert):
    first, last = (alert[key][:19].replace("T", " ") for key in ("first_seen", "last_seen"))
    rows = [
        ("When", f"{first} UTC" if first == last else f"{first} to {last} UTC"),
        ("Events", alert["event_count"]),
        ("Host", _join(alert["host"])),
        ("User", _join(alert["user"])),
        ("Changed account", _join(alert["target_user"])),
        *(("Source", _describe_source(source)) for source in alert.get("sources", [])),
        ("MITRE ATT&CK", f"{_join(alert['mitre_techniques'])} ({_join(alert['mitre_tactics'])})"),
    ]
    lines = [f"{alert['level'].upper()}: {alert['title']}", alert["description"]]
    lines += [f"  {name + ':':<17}{value}" for name, value in rows if value]
    return "\n".join(_clean(line) for line in lines)


def _describe_source(source):
    parts = [source["ip"], describe(source)]
    if "abuse_score" in source:
        parts.append(
            f"AbuseIPDB score {source['abuse_score']}% from {source['abuse_reports']} reports"
        )
    if "vt_engines" in source:
        parts.append(
            f"VirusTotal {source['vt_malicious']} of {source['vt_engines']} call it malicious"
        )
    return " | ".join(part for part in parts if part)


def _join(values, limit=5):
    shown = ", ".join(value[:100] for value in values[:limit])
    return shown + (f" and {len(values) - limit} more" if len(values) > limit else "")


def _clean(text):
    """Attackers choose some of this text, such as user names.

    Keep them from adding lines, or a link that someone might click.
    """
    text = "".join(char if char.isprintable() else "?" for char in text)
    return text.replace("://", "[:]//")
