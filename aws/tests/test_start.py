"""Run start.sh with pretend commands, and check what it does and in which order."""

import os
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).parent.parent / "start.sh"


@pytest.fixture
def server(tmp_path):
    """A pretend server. Every command writes its name to calls.txt."""
    code = tmp_path / "minisoc"
    commands = tmp_path / "commands"
    (code / "aws").mkdir(parents=True)
    commands.mkdir()
    shutil.copy(SCRIPT, code / "aws")

    def add(name, then=""):
        path = commands / name
        path.write_text(f'#!/bin/bash\necho "{name} $*" >> "{tmp_path}/calls.txt"\n{then}\n')
        path.chmod(0o755)

    for name in ("shutdown", "git", "docker"):
        add(name)
    add("aws", r"printf 'REDIS_PASSWORD=one\r\nSMTP_USER=two\r\n'")

    def run():
        result = subprocess.run(
            ["bash", code / "aws" / "start.sh"],
            env={"PATH": f"{commands}:{os.environ['PATH']}", "RETRY_SECONDS": "0"},
            capture_output=True,
            text=True,
        )
        calls = (tmp_path / "calls.txt").read_text().splitlines()
        return result, calls

    run.add = add
    run.env = code / ".env"
    return run


def test_plans_the_shutdown_before_anything_else(server):
    result, calls = server()
    assert result.returncode == 0, result.stderr
    assert calls[0] == "shutdown -h +180"
    assert [call.split()[0] for call in calls] == ["shutdown", "git", "aws", "docker", "docker"]
    assert calls[3] == "docker compose up -d --build --wait"


def test_writes_the_settings_for_root_only(server):
    server()
    assert server.env.read_bytes() == (
        b"REDIS_PASSWORD=one\nSMTP_USER=two\n"
        b"COMPOSE_FILE=docker-compose.yml:docker-compose.aws.yml\n"
    )
    assert server.env.stat().st_mode & 0o777 == 0o600


def test_starts_with_the_old_code_if_github_fails(server):
    server.add("git", "exit 1")
    result, calls = server()
    assert result.returncode == 0
    assert "docker compose up -d --build --wait" in calls


def test_without_settings_it_stops_but_still_shuts_down_later(server):
    server.add("aws", "exit 1")
    result, calls = server()
    assert result.returncode == 1
    assert "/minisoc/env" in result.stderr
    assert calls[0] == "shutdown -h +180"
    assert not any(call.startswith("docker") for call in calls)
