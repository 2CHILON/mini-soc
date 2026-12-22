"""MiniSOC attack simulator: writes the logs of a pretend break-in.

It only writes to the log files that MiniSOC watches. It never connects to anything.
"""

import argparse
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from random import Random

from attack import plan

# The files that agent/sources.toml watches
LINES = {"linux": "auth.log", "web": "access.log"}
EXPORT = "simulated-attack.json"


def save(folder, source, text):
    if source in LINES:
        _append(folder / LINES[source], text)
        return
    # Exports are read as a whole, so the agent must never see half of one.
    unfinished = folder / f"{EXPORT}.part"
    unfinished.write_text(text, encoding="utf-8")
    os.replace(unfinished, folder / EXPORT)


def _append(path, line):
    with open(path, "ab+") as file:
        # If the last line was left open, close it, or the two would become one.
        if file.tell():
            file.seek(-1, os.SEEK_END)
            if file.read(1) != b"\n":
                line = "\n" + line
        file.write(f"{line}\n".encode())


def run(steps, folder, pause=time.sleep):
    """Write every step. Returns how many alerts it should cause."""
    for number, step in enumerate(steps, 1):
        print(f"\nStep {number} of {len(steps)}: {step.title}")
        for entry in step.entries:
            save(folder, entry.source, entry.write(datetime.now(timezone.utc)))
            pause(entry.wait)
        for title, technique in step.alerts:
            print(f"  Expected alert: {title} ({technique})")
    return sum(len(step.alerts) for step in steps)


def main():
    options = argparse.ArgumentParser(description=__doc__)
    options.add_argument("--folder", type=Path, default=Path("/logs"))
    options.add_argument(
        "--fast", action="store_true", help="write everything at once, without pauses"
    )
    args = options.parse_args()

    print("Simulated attack. Only log files are written, and nothing is really attacked.")
    pause = (lambda _: None) if args.fast else time.sleep
    try:
        alerts = run(plan(Random()), args.folder, pause)
    except KeyboardInterrupt:
        sys.exit("\nStopped. The steps so far are in the logs.")
    except OSError as error:
        sys.exit(f"Cannot write the logs: {error}")
    print(f"\nDone. {alerts} new alerts should be on the dashboard within a minute:")
    print("http://localhost:8080")


if __name__ == "__main__":
    main()
