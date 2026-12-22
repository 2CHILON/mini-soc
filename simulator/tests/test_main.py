import json
import sys

import pytest

import main
from main import EXPORT, save


def test_lines_are_added_after_existing_logs(tmp_path):
    log = tmp_path / "auth.log"
    log.write_bytes(b"old line\nline without an end")
    save(tmp_path, "linux", "new 1")
    save(tmp_path, "linux", "new 2")
    assert log.read_bytes() == b"old line\nline without an end\nnew 1\nnew 2\n"


def test_missing_log_is_created(tmp_path):
    save(tmp_path, "web", "first")
    assert (tmp_path / "access.log").read_bytes() == b"first\n"


def test_export_is_replaced_as_a_whole(tmp_path):
    save(tmp_path, "windows", "[1, 2, 3]")
    save(tmp_path, "windows", "[4]")
    assert [path.name for path in tmp_path.iterdir()] == [EXPORT]
    assert json.loads((tmp_path / EXPORT).read_text()) == [4]


def test_command_writes_all_logs_and_says_what_to_expect(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["main.py", "--fast", "--folder", str(tmp_path)])
    main.main()
    assert {path.name for path in tmp_path.iterdir()} == {"auth.log", "access.log", EXPORT}
    output = capsys.readouterr().out
    assert "Expected alert: SSH Brute Force (T1110.001)" in output
    assert "10 new alerts" in output


def test_missing_folder_is_explained(tmp_path, monkeypatch):
    folder = str(tmp_path / "missing")
    monkeypatch.setattr(sys, "argv", ["main.py", "--fast", "--folder", folder])
    with pytest.raises(SystemExit, match="Cannot write the logs"):
        main.main()
