import pytest

import store as store_module
from normalizer import to_events
from store import StoreBusy


def search(store, query):
    store.client.indices.refresh(index=store.index)
    result = store.client.search(index=store.index, body={"query": query})
    return [hit["_source"] for hit in result["hits"]["hits"]]


def test_event_is_stored_once_and_not_overwritten(store, entry):
    [(event_id, event)] = to_events(entry("my test line"))
    assert store.save([(event_id, event)]) == {}
    assert store.save([(event_id, event | {"host": "changed"})]) == {}
    assert [found["host"] for found in search(store, {"match_all": {}})] == ["test-host"]


def test_prepare_can_run_again_and_keeps_events(store, entry):
    store.save(to_events(entry("my test line")))
    store.prepare()
    assert len(search(store, {"match_all": {}})) == 1


def test_searches_that_detection_needs(store, entry):
    raw = (
        '203.0.113.4 - - [22/Dec/2026:10:00:00 +0000] "GET /?q=1+Union%20SELECT'
        ' HTTP/1.1" 200 1 "-" "SQLMap/1.8"'
    )
    store.save(to_events(entry(raw, "web_access")))
    for query in (
        {"wildcard": {"url_decoded": "*union select*"}},
        {"query_string": {"query": r"url_decoded:*UNION\ select*"}},
        {"query_string": {"query": "user_agent:*sqlmap*"}},
        {"term": {"src_ip": "203.0.113.0/24"}},
        {"range": {"timestamp": {"gte": "2026-12-22", "lt": "2026-12-23"}}},
    ):
        assert len(search(store, query)) == 1, query


def test_refused_event_does_not_stop_others(store, entry):
    [(_, good)] = to_events(entry("my test line"))
    refused = store.save([("bad", good | {"src_ip": "not an ip"}), ("good", good)])
    assert list(refused) == ["bad"]
    assert len(search(store, {"match_all": {}})) == 1


def test_very_long_and_strange_text_is_accepted(store, entry):
    raw = f"Dec 22 10:00:00 h sudo: a : PWD=/ ; USER=root ; COMMAND={'é' * 100_000}\x00\ud800"
    assert store.save(to_events(entry(raw))) == {}


def test_full_disk_is_temporary(store, monkeypatch):
    blocked = {"create": {"_id": "x", "status": 429, "error": "disk is full"}}
    monkeypatch.setattr(
        store_module.helpers, "streaming_bulk", lambda *_, **__: [(False, blocked)]
    )
    with pytest.raises(StoreBusy, match="disk is full"):
        store.save([("x", {})])
