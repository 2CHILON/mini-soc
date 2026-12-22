import time

import pytest
import requests
from conftest import CACHE

import intel as intel_module
from intel import AbuseIPDB, Intel, VirusTotal

ABUSE = {"data": {"abuseConfidenceScore": 100, "totalReports": 52, "isp": "x"}}
VOTES = {"malicious": 12, "suspicious": 1, "undetected": 30, "harmless": 50, "timeout": 0}
VIRUS = {"data": {"attributes": {"last_analysis_stats": VOTES}}}


@pytest.fixture
def abuse(web):
    web.answers["/check"] = (200, {}, ABUSE)
    return AbuseIPDB("abuse-key", f"{web.url}/check")


@pytest.fixture
def virus(web):
    web.answers["/ip/9.1.2.3"] = (200, {}, VIRUS)
    return VirusTotal("virus-key", f"{web.url}/ip")


def test_questions_and_answers(web, abuse, virus):
    assert abuse.check("9.1.2.3") == {"abuse_score": 100, "abuse_reports": 52}
    assert virus.check("9.1.2.3") == {"vt_malicious": 12, "vt_engines": 93}
    first, second = web.requests
    assert "ipAddress=9.1.2.3" in first.path
    assert (first.headers["Key"], second.headers["x-apikey"]) == ("abuse-key", "virus-key")


def test_virustotal_is_asked_four_times_a_minute(web, virus):
    virus.check("9.1.2.3")
    assert virus.check("9.1.2.3") is None
    assert 14 < virus.resume_at - time.time() <= 15
    assert len(web.requests) == 1


@pytest.mark.parametrize(
    ("answer", "pause"),
    [
        ((429, {"Retry-After": "7200"}, b""), 7200),
        ((429, {}, b""), 60),
        ((500, {}, b""), 60),
        ((401, {}, b""), 3600),
        ((200, {}, b"not json"), 60),
        ((200, {}, {"data": None}), 60),
    ],
)
def test_service_is_left_alone_after_a_problem(web, abuse, caplog, answer, pause):
    web.answers["/check"] = answer
    assert abuse.check("9.1.2.3") is None
    assert abuse.check("9.1.2.3") is None
    assert len(web.requests) == 1
    assert abuse.resume_at - time.time() == pytest.approx(pause, abs=2)
    assert "abuse-key" not in caplog.text


def test_unreachable_service_is_not_an_error(monkeypatch, abuse):
    def fail(**_):
        raise requests.ConnectionError

    monkeypatch.setattr(intel_module.requests, "get", fail)
    assert abuse.check("9.1.2.3") is None


def test_answers_are_remembered_for_a_day(web, client, abuse, monkeypatch):
    intel = Intel(client, [abuse], CACHE)
    expected = ({"abuse_score": 100, "abuse_reports": 52}, False)
    assert intel.check("9.1.2.3") == expected
    assert intel.check("9.1.2.3") == expected
    assert len(web.requests) == 1
    monkeypatch.setattr(intel_module, "KEEP_SECONDS", -1)
    assert intel.check("9.1.2.3") == expected
    assert len(web.requests) == 2


@pytest.mark.parametrize("ip", ["10.0.0.1", "192.168.1.5", "203.0.113.4", "::1", "224.0.0.1"])
def test_private_addresses_are_never_sent(web, client, abuse, ip):
    assert Intel(client, [abuse], CACHE).check(ip) == ({}, False)
    assert web.requests == []


def test_long_pauses_are_not_waited_for(client, abuse):
    intel = Intel(client, [abuse], CACHE)
    abuse.resume_at = time.time() + 20
    assert intel.check("9.1.2.3") == ({}, True)
    abuse.resume_at = time.time() + 5000
    assert intel.check("9.1.2.3") == ({}, False)
