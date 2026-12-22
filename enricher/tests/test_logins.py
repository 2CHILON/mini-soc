import logins as logins_module

PARIS, LONDON, TOKYO, NO_PLACE = "9.1.0.1", "9.2.0.1", "9.3.0.1", "10.0.0.1"


def login(clock, ip, user="ana", day=22):
    return (
        f"Dec {day} {clock} linux-01 sshd[1]: Accepted password for {user} from {ip} port 2 ssh2"
    )


def check(detector, enricher, alerts):
    detector.step()
    enricher.step()
    return [alert["title"] for alert in alerts()]


def test_new_country(add, detector, enricher, alerts):
    add("linux_auth", login("08:00:00", PARIS, day=20), login("08:00:00", TOKYO))
    assert check(detector, enricher, alerts) == ["Login From New Country"]
    [alert] = alerts()
    assert (alert["user"], alert["src_ip"], alert["level"]) == (["ana"], [TOKYO], "medium")
    assert alert["mitre_techniques"] == ["T1078"]
    assert alert["event_ids"] == ["id-2"]
    assert alert["first_seen"] == "2026-12-22T08:00:00+00:00"
    assert alert["sources"][0]["country"] == "Japan"


def test_impossible_travel(add, detector, enricher, alerts):
    add(
        "linux_auth",
        login("08:00:00", PARIS, day=20),
        login("08:00:00", TOKYO, day=21),
        login("08:00:00", PARIS),
        login("09:00:00", TOKYO),
    )
    titles = check(detector, enricher, alerts)
    assert titles == ["Impossible Travel", "Login From New Country"]
    alert = alerts()[0]
    assert (alert["src_ip"], alert["event_ids"]) == ([TOKYO, PARIS], ["id-4", "id-3"])
    assert alert["first_seen"] == "2026-12-22T08:00:00+00:00"
    assert alert["last_seen"] == "2026-12-22T09:00:00+00:00"


def test_normal_logins_make_no_alert(add, detector, enricher, alerts):
    add(
        "linux_auth",
        login("08:00:00", PARIS),
        login("08:01:00", PARIS),
        login("08:02:00", NO_PLACE),
        login("08:03:00", TOKYO, user="ben"),  # Another account
        login("08:04:00", PARIS),
    )
    assert check(detector, enricher, alerts) == []


def test_short_distance_is_only_a_new_country(add, detector, enricher, alerts):
    add("linux_auth", login("08:00:00", PARIS), login("08:01:00", LONDON))
    assert check(detector, enricher, alerts) == ["Login From New Country"]


def test_failed_logins_do_not_count(add, detector, enricher, alerts):
    failed = login("08:01:00", TOKYO).replace("Accepted", "Failed")
    add("linux_auth", login("08:00:00", PARIS), failed)
    assert check(detector, enricher, alerts) == []


def test_logins_in_the_same_second(add, detector, enricher, alerts):
    add("linux_auth", login("08:00:00", PARIS), login("08:00:00", TOKYO))
    titles = check(detector, enricher, alerts)
    assert titles == ["Impossible Travel", "Login From New Country"]
    assert alerts()[1]["src_ip"] == [TOKYO]


def test_country_is_forgotten_after_90_days(add, detector, enricher, alerts):
    old = login("08:00:00", TOKYO).replace("Dec 22", "Sep 10")
    add("linux_auth", old, login("08:00:00", PARIS, day=15), login("08:00:00", TOKYO))
    assert check(detector, enricher, alerts) == ["Login From New Country"]


def test_repeats_are_one_alert_a_day(add, detector, enricher, alerts):
    add("linux_auth", *[login(f"08:{n:02}:00", (PARIS, TOKYO)[n % 2]) for n in range(10)])
    titles = check(detector, enricher, alerts)
    assert titles == ["Impossible Travel", "Login From New Country"]
    add("linux_auth", login("08:30:00", TOKYO), login("08:31:00", PARIS))
    assert check(detector, enricher, alerts) == titles


def test_logins_are_read_in_pages(add, detector, enricher, alerts, monkeypatch):
    monkeypatch.setattr(logins_module, "PAGE", 2)
    add("linux_auth", *[login(f"08:0{n}:00", PARIS) for n in range(4)], login("09:00:00", TOKYO))
    detector.step()
    assert [enricher.step() for _ in range(4)] == [True, True, False, False]
    assert len(alerts()) == 2


def test_old_logins_are_checked_when_the_database_arrives(add, detector, enricher, alerts):
    reader, enricher.locator.reader = enricher.locator.reader, None
    path = enricher.locator.path
    hidden = path.rename(path.with_suffix(".hidden"))
    add("linux_auth", login("08:00:00", PARIS), login("08:01:00", TOKYO))
    assert check(detector, enricher, alerts) == []
    hidden.rename(path)
    reader.close()
    assert len(check(detector, enricher, alerts)) == 2
