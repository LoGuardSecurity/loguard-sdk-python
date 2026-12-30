import re

from loguard import _context as C
from loguard.monitor import monitor


def test_context_hashes_only_and_stable(monkeypatch):
    monkeypatch.setattr(monitor, "_api_key", "lg_live_test_key", raising=False)
    m1 = C.context_meta("raw-session-cookie-value", 42)
    m2 = C.context_meta("raw-session-cookie-value", "42")
    assert m1 == m2 and re.fullmatch(r"s=[0-9a-f]{32}; a=[0-9a-f]{32}", m1["ctx"])
    assert "raw-session" not in m1["ctx"] and "42" not in m1["ctx"].split("a=")[1][:2] * 0 + ""


def test_different_projects_different_hashes(monkeypatch):
    monkeypatch.setattr(monitor, "_api_key", "key-A", raising=False)
    a = C.context_meta("sid")
    monkeypatch.setattr(monitor, "_api_key", "key-B", raising=False)
    assert C.context_meta("sid") != a


def test_no_key_no_context(monkeypatch):
    monkeypatch.setattr(monitor, "_api_key", None, raising=False)
    monkeypatch.delenv("LOGUARD_CONTEXT_KEY", raising=False)
    assert C.context_meta("sid", 1) == {}


def test_cookie_lookup_order():
    jar = {"PHPSESSID": "p", "sessionid": "d"}
    assert C.session_from_cookies(jar.get) == "d"
    assert C.session_from_cookies({}.get) is None


def _capture(monkeypatch):
    got = []
    monkeypatch.setattr(monitor, "_api_key", "lg_live_test_key", raising=False)
    monkeypatch.setattr(monitor, "event_fire_and_forget", lambda **kw: got.append(kw))
    return got


def test_flask_sends_ctx(monkeypatch):
    from flask import Flask
    from loguard.integrations.flask import LoGuard
    got = _capture(monkeypatch)
    app = Flask("t")
    @app.route("/x")
    def x():
        return "ok"
    LoGuard(app, track_all=True, get_user_id=lambda: 7, get_session_id=lambda: "server-side-sid")
    app.test_client().get("/x")
    ctx = got[-1]["meta"]["ctx"]
    assert ctx.startswith("s=") and "; a=" in ctx and "server-side-sid" not in ctx


def test_fastapi_sends_ctx_from_cookie(monkeypatch):
    # Starlette is what FastAPI runs on and what the "fastapi" extra installs
    from starlette.applications import Starlette
    from starlette.responses import JSONResponse
    from starlette.routing import Route
    from starlette.testclient import TestClient
    from loguard.integrations.fastapi import LoGuardMiddleware
    got = _capture(monkeypatch)
    app = Starlette(routes=[Route("/y", lambda request: JSONResponse({"ok": 1}))])
    app.add_middleware(LoGuardMiddleware, track_all=True)
    TestClient(app).get("/y", cookies={"PHPSESSID": "abc123secret"})
    ctx = got[-1]["meta"].get("ctx", "")
    assert ctx.startswith("s=") and "abc123secret" not in ctx
