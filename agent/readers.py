"""Read new log entries from files, without interpreting what they say.

A reader takes the position saved after the last read and yields batches. Each
batch holds new entries plus the position to save once those entries are stored.
"""

import hashlib
import io
import json
import logging
import os
from dataclasses import dataclass
from itertools import islice
from pathlib import Path

from evtx import PyEvtxParser

log = logging.getLogger("agent.readers")

# Text files are read this many bytes at a time. A longer line is split.
BLOCK_BYTES = 256 * 1024
# How much of the start of a file is used to recognise it.
HEAD_BYTES = 1024
# Exports are sent this many events at a time.
EXPORT_BATCH = 200
# A JSON export is loaded into memory in one go, so its size is limited.
MAX_JSON_BYTES = 20 * 1024 * 1024


class UnreadableFile(Exception):
    """The file is damaged, too large, or still being written."""


@dataclass(frozen=True)
class Entry:
    raw: str
    # Where the entry sits in its file. Two identical log lines are separate
    # events, and this is what tells them apart.
    location: str = ""


@dataclass(frozen=True)
class Batch:
    entries: list[Entry]
    position: dict


def read_new(path, position):
    """Yield batches of entries added since position ({} means from the start)."""
    if Path(path).suffix.lower() in (".evtx", ".json"):
        return read_export(path, position)
    return read_lines(path, position)


def read_lines(path, position):
    """Follow a growing text file, such as auth.log or access.log."""
    with open(path, "rb") as file:
        offset = position.get("offset", 0) if _is_same_file(file, position) else 0
        while True:
            file.seek(offset)
            block = file.read(BLOCK_BYTES)
            end = block.rfind(b"\n") + 1
            if end == 0:
                if len(block) < BLOCK_BYTES:
                    return  # Nothing new, or the last line is still being written.
                end = len(block)

            entries = []
            for line in io.BytesIO(block[:end]):
                text = line.rstrip(b"\r\n").decode("utf-8", "backslashreplace")
                if text.strip():
                    entries.append(Entry(text, f"{path}:{offset}"))
                offset += len(line)

            head_length = min(offset, HEAD_BYTES)
            yield Batch(
                entries,
                {
                    "offset": offset,
                    "head_length": head_length,
                    "head": _hash_head(file, head_length),
                },
            )


def _is_same_file(file, position):
    """Detect log rotation: a shorter file or a different start means a new file."""
    if not position:
        return False
    if os.fstat(file.fileno()).st_size < position["offset"]:
        return False
    return _hash_head(file, position["head_length"]) == position["head"]


def _hash_head(file, length):
    file.seek(0)
    return hashlib.sha256(file.read(length)).hexdigest()


def read_export(path, position):
    """Read a complete export. If the file changes, it is read again from the start."""
    info = os.stat(path)
    stamp = [info.st_size, info.st_mtime_ns]
    if position.get("done") and position["stamp"] == stamp:
        return

    with open(path, "rb") as file:
        digest = hashlib.file_digest(file, "sha256").hexdigest()
    if position.get("digest") != digest:
        position = {"count": 0, "done": False}

    count = position["count"]
    if not position["done"]:
        load = _evtx_events if Path(path).suffix.lower() == ".evtx" else _json_events
        events = islice(load(path), count, None)
        while chunk := list(islice(events, EXPORT_BATCH)):
            count += len(chunk)
            yield Batch(
                [Entry(raw) for raw in chunk],
                {"stamp": stamp, "digest": digest, "count": count, "done": False},
            )
    yield Batch([], {"stamp": stamp, "digest": digest, "count": count, "done": True})


def _evtx_events(path):
    try:
        records = PyEvtxParser(str(path)).records_json()
    except (RuntimeError, OSError) as error:
        raise UnreadableFile(f"not a readable EVTX file: {error}") from error
    while True:
        try:
            yield next(records)["data"]
        except StopIteration:
            return
        except RuntimeError as error:
            log.warning("Skipped a damaged record in %s: %s", path, error)


def _json_events(path):
    data = Path(path).read_bytes()
    if len(data) > MAX_JSON_BYTES:
        raise UnreadableFile(f"larger than {MAX_JSON_BYTES} bytes, export it as EVTX")
    # Windows PowerShell saves text as UTF-16 by default.
    is_utf16 = data.startswith((b"\xff\xfe", b"\xfe\xff"))
    try:
        events = json.loads(data.decode("utf-16" if is_utf16 else "utf-8-sig"))
    except ValueError as error:
        raise UnreadableFile(f"not valid JSON: {error}") from error
    for event in events if isinstance(events, list) else [events]:
        yield json.dumps(event, ensure_ascii=False, separators=(",", ":"))
