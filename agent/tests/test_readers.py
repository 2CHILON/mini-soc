import json
import os

import pytest

import readers
from readers import UnreadableFile, read_new


def read_all(path, position=None):
    """Return the entries as text, plus the last saved position."""
    position = position or {}
    raw = []
    for batch in read_new(str(path), position):
        raw += [entry.raw for entry in batch.entries]
        position = batch.position
    return raw, position


def test_only_new_lines_are_read(tmp_path):
    path = tmp_path / "auth.log"
    path.write_text("one\ntwo\n")
    raw, position = read_all(path)
    assert raw == ["one", "two"]

    assert read_all(path, position)[0] == []

    with path.open("a") as file:
        file.write("three\n")
    assert read_all(path, position)[0] == ["three"]


def test_unfinished_line_waits_until_it_is_complete(tmp_path):
    path = tmp_path / "auth.log"
    path.write_text("done\nhalf")
    raw, position = read_all(path)
    assert raw == ["done"]

    with path.open("a") as file:
        file.write(" finished\n")
    assert read_all(path, position)[0] == ["half finished"]


@pytest.mark.parametrize("new_content", ["new\n", "a new file that is longer\n"])
def test_rotated_file_is_read_from_the_start(tmp_path, new_content):
    path = tmp_path / "auth.log"
    path.write_text("old line one\n")
    _, position = read_all(path)

    path.write_text(new_content)
    assert read_all(path, position)[0] == [new_content.strip()]


def test_windows_line_endings_and_blank_lines(tmp_path):
    path = tmp_path / "access.log"
    path.write_bytes(b"one\r\n\r\ntwo\r\n")
    assert read_all(path)[0] == ["one", "two"]


def test_unusual_bytes_are_kept(tmp_path):
    path = tmp_path / "access.log"
    path.write_bytes(b"GET /\xff\xfe\rfake line\n")
    assert read_all(path)[0] == ["GET /\\xff\\xfe\rfake line"]


def test_line_longer_than_a_block_does_not_block_the_file(tmp_path, monkeypatch):
    monkeypatch.setattr(readers, "BLOCK_BYTES", 10)
    path = tmp_path / "access.log"
    path.write_text("x" * 25 + "\nnext\n")
    raw, _ = read_all(path)
    assert "".join(raw) == "x" * 25 + "next"
    assert raw[-1] == "next"


def test_identical_lines_are_separate_entries(tmp_path):
    path = tmp_path / "access.log"
    path.write_text("same\nsame\n")
    entries = [e for batch in read_new(str(path), {}) for e in batch.entries]
    assert len({entry.location for entry in entries}) == 2


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "utf-16"])
def test_json_export_encodings(tmp_path, encoding):
    path = tmp_path / "events.json"
    path.write_text('[{"user": "José"}, {"user": "b"}]', encoding=encoding)
    raw, position = read_all(path)
    assert [json.loads(event)["user"] for event in raw] == ["José", "b"]
    assert read_all(path, position)[0] == []


def test_export_continues_after_an_interruption(tmp_path, monkeypatch):
    monkeypatch.setattr(readers, "EXPORT_BATCH", 2)
    path = tmp_path / "events.json"
    path.write_text("[1, 2, 3, 4, 5]")
    first = next(iter(read_new(str(path), {})))
    assert [entry.raw for entry in first.entries] == ["1", "2"]
    assert read_all(path, first.position)[0] == ["3", "4", "5"]


def test_copied_export_with_same_content_is_not_read_again(tmp_path):
    path = tmp_path / "events.json"
    path.write_text("[1]")
    _, position = read_all(path)
    os.utime(path, (1, 1))
    assert read_all(path, position)[0] == []

    path.write_text("[1, 2]")
    assert read_all(path, position)[0] == ["1", "2"]


@pytest.mark.parametrize("name", ["broken.json", "broken.evtx"])
def test_damaged_export_is_reported(tmp_path, name):
    path = tmp_path / name
    path.write_text('[{"half": ')
    with pytest.raises(UnreadableFile):
        read_all(path)


def test_oversized_json_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(readers, "MAX_JSON_BYTES", 5)
    path = tmp_path / "events.json"
    path.write_text("[1, 2, 3]")
    with pytest.raises(UnreadableFile, match="larger than"):
        read_all(path)


def test_real_evtx_file(samples):
    raw, position = read_all(samples / "windows-security.evtx")
    event_ids = [json.loads(event)["Event"]["System"]["EventID"] for event in raw]
    assert len(event_ids) == 7
    assert 4625 in event_ids  # A failed Windows login
    assert read_all(samples / "windows-security.evtx", position)[0] == []
