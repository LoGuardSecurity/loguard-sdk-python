"""Server-side drops must be visible: parsed reasons, counters, rate-limited warnings."""
import logging

from loguard import _transport as t
import importlib
monitor_module = importlib.import_module("loguard.monitor")
from loguard.monitor import _Monitor


def test_parse_reasons_new_server():
    r = t.parse_ingest_response({"ok": True, "accepted": 0, "dropped": 3,
                                 "dropped_by_reason": {"feature_unavailable": 2, "ts_window": 1}})
    assert r.dropped_by_reason == {"feature_unavailable": 2, "ts_window": 1}


def test_parse_reasons_old_server_reports_unspecified():
    r = t.parse_ingest_response({"ok": True, "accepted": 0, "dropped": 2, "hint": "feature_unavailable"})
    assert r.dropped_by_reason == {"unspecified": 2}


def test_parse_reasons_bad_values_ignored():
    r = t.parse_ingest_response({"dropped": 1, "dropped_by_reason": {"x": "nope", "y": -4, "feature_unavailable": 1}})
    assert r.dropped_by_reason == {"feature_unavailable": 1}


def test_no_drops_no_reasons():
    assert t.parse_ingest_response({"ok": True, "accepted": 5, "dropped": 0}).dropped_by_reason == {}


def test_monitor_counts_and_warns_once(caplog, monkeypatch):
    m = _Monitor()
    res = t.parse_ingest_response({"dropped": 2, "dropped_by_reason": {"feature_unavailable": 2}})
    with caplog.at_level(logging.WARNING, logger="loguard"):
        m._note_server_drops(res)
        m._note_server_drops(res)                       # within interval: counted, not re-logged
    stats = m.delivery_stats
    assert stats["server_dropped"] == 4
    assert stats["server_dropped_by_reason"] == {"feature_unavailable": 4}
    warns = [r for r in caplog.records if "did not store" in r.getMessage()]
    assert len(warns) == 1 and "feature_unavailable" in warns[0].getMessage()
    assert "plan" in warns[0].getMessage()


def test_monitor_warns_again_after_interval(caplog, monkeypatch):
    m = _Monitor()
    res = t.parse_ingest_response({"dropped": 1, "dropped_by_reason": {"ts_window": 1}})
    clock = [1000.0]
    monkeypatch.setattr(monitor_module.time, "monotonic", lambda: clock[0])
    with caplog.at_level(logging.WARNING, logger="loguard"):
        m._note_server_drops(res)
        clock[0] += monitor_module._DROP_WARN_INTERVAL + 1
        m._note_server_drops(res)
    assert len([r for r in caplog.records if "did not store" in r.getMessage()]) == 2


def test_worker_feeds_drop_accounting(monkeypatch):
    m = _Monitor()
    m.init(api_key="test-only-key", base_url="https://example.invalid")
    monkeypatch.setattr(m, "_send_events_sync",
                        lambda evs: t.parse_ingest_response({"accepted": 0, "dropped": len(evs),
                                                             "dropped_by_reason": {"feature_unavailable": len(evs)}}))
    m.event_fire_and_forget(type="http_error", ip="203.0.113.10", path="/x", status_code=404)
    assert m.flush(5)
    assert m.delivery_stats["server_dropped_by_reason"] == {"feature_unavailable": 1}
    m.shutdown(5)
