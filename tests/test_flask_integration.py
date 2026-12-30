"""Flask integration: same telemetry contract as Django/FastAPI, WSGI-level, never breaks the app."""
import json
from unittest.mock import patch

import pytest

flask = pytest.importorskip("flask")
from flask import Flask, Response, abort, g, request  # noqa: E402
from werkzeug.middleware.proxy_fix import ProxyFix  # noqa: E402

from loguard.integrations.flask import LoGuard  # noqa: E402


def make_app(**opts):
    app = Flask(__name__)

    @app.route("/ok")
    def ok():
        return "fine"

    @app.route("/denied")
    def denied():
        abort(401)

    @app.route("/boom")
    def boom():
        raise RuntimeError("app failure")

    @app.route("/login", methods=["POST"])
    def login():
        data = request.get_json(force=True)
        return {"user": data.get("user")}, 403

    @app.route("/stream")
    def stream():
        return Response((c for c in ["a", "b", "c"]), status=404)

    @app.route("/me")
    def me():
        g.user = {"id": 42}
        return "x", 404

    LoGuard(app, **opts)
    return app


@pytest.fixture
def sent():
    with patch("loguard.integrations.flask._monitor") as m:
        yield m.event_fire_and_forget


def kw(sent):
    assert sent.call_count == 1, sent.call_args_list
    return sent.call_args.kwargs


def test_success_is_not_sent_by_default(sent):
    assert make_app().test_client().get("/ok").status_code == 200
    sent.assert_not_called()


def test_404_is_http_error(sent):
    make_app().test_client().get("/nope", environ_base={"REMOTE_ADDR": "198.51.100.7"})
    k = kw(sent)
    assert (k["type"], k["status_code"], k["path"], k["ip"]) == ("http_error", 404, "/nope", "198.51.100.7")
    assert k["meta"]["method"] == "GET" and k["meta"]["duration_ms"] >= 0
    assert "headers" not in k["meta"]          # headers are an explicit allow-list


def test_401_is_login_failed(sent):
    make_app().test_client().get("/denied")
    assert kw(sent)["type"] == "login_failed"


def test_unhandled_exception_reported_as_500_and_app_result_preserved(sent):
    r = make_app().test_client().get("/boom")
    assert r.status_code == 500
    assert kw(sent)["status_code"] == 500


def test_track_all_sends_success(sent):
    make_app(track_all=True).test_client().get("/ok")
    assert kw(sent)["status_code"] == 200


def test_tracked_headers_allowlist_never_credentials(sent):
    make_app(track_headers=["User-Agent", "Authorization", "Cookie"]).test_client().get(
        "/nope", headers={"User-Agent": "scanner/1.0", "Authorization": "Bearer s3cr3t", "Cookie": "a=b"})
    assert kw(sent)["meta"]["headers"] == {"user-agent": "scanner/1.0"}


def test_security_capture_sends_redacted_query_and_body(sent):
    app = make_app(security_capture=True)
    r = app.test_client().post("/login?q=1%27%20OR%201=1&token=abc",
                               data=json.dumps({"user": "alice", "password": "hunter2"}),
                               content_type="application/json")
    assert r.status_code == 403 and r.get_json() == {"user": "alice"}   # app still read its body
    k = kw(sent)
    assert k["type"] == "http_request"
    flat = json.dumps(k["meta"])
    assert "hunter2" not in flat and "abc" not in flat                    # secrets never leave
    assert "alice" in flat and "OR 1=1" in flat                           # detector input kept


def test_security_capture_sends_success_too(sent):
    make_app(security_capture=True).test_client().get("/ok?a=b")
    assert kw(sent)["type"] == "http_request"


def test_body_not_preread_when_app_does_not_read(sent):
    make_app(security_capture=True).test_client().post("/nope", data='{"a":1}', content_type="application/json")
    assert kw(sent)["meta"].get("body_unavailable") is True


def test_body_too_large_is_omitted(sent):
    app = make_app(security_capture=True, max_body_bytes=16)
    app.test_client().post("/login", data=json.dumps({"user": "x" * 100}), content_type="application/json")
    assert kw(sent)["meta"].get("body_too_large") is True


def test_streaming_response_not_buffered(sent):
    r = make_app().test_client().get("/stream")
    assert r.data == b"abc" and kw(sent)["status_code"] == 404


def test_user_id_from_app_context(sent):
    make_app(get_user_id=lambda: g.get("user", {}).get("id")).test_client().get("/me")
    assert kw(sent)["user_id"] == "42"


def test_proxyfix_client_ip(sent):
    app = make_app()
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1)       # Tradelog order: ProxyFix inside create_app...
    LoGuard().init_app(app)                              # ...and our wrapper added after it
    sent.reset_mock()
    app.test_client().get("/nope", headers={"X-Forwarded-For": "203.0.113.10"}, environ_base={"REMOTE_ADDR": "127.0.0.1"})
    assert sent.call_args.kwargs["ip"] == "203.0.113.10"


def test_trusted_proxies_without_proxyfix(sent):
    make_app(trusted_proxies=["127.0.0.1/32"]).test_client().get(
        "/nope", headers={"X-Forwarded-For": "203.0.113.11"}, environ_base={"REMOTE_ADDR": "127.0.0.1"})
    assert kw(sent)["ip"] == "203.0.113.11"


def test_untrusted_xff_ignored(sent):
    make_app().test_client().get("/nope", headers={"X-Forwarded-For": "203.0.113.11"},
                                 environ_base={"REMOTE_ADDR": "198.51.100.9"})
    assert kw(sent)["ip"] == "198.51.100.9"


def test_telemetry_failure_never_breaks_app():
    with patch("loguard.integrations.flask._monitor") as m:
        m.event_fire_and_forget.side_effect = RuntimeError("queue exploded")
        assert make_app().test_client().get("/nope").status_code == 404


def test_extension_registered():
    app = make_app()
    assert isinstance(app.extensions["loguard"], LoGuard)
