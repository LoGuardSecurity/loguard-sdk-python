"""Flask integration: WSGI-level HTTP telemetry with optional bounded field capture.

    from loguard import monitor
    from loguard.integrations.flask import LoGuard

    monitor.init(api_key=..., base_url=...)
    LoGuard(app)                                   # or LoGuard(...).init_app(app)

Mirrors the Django/FastAPI integrations: by default responses with statuses in
DEFAULT_STATUSES are queued (401 -> "login_failed", others -> "http_error").
security_capture=True queues every request as "http_request" with bounded,
redacted query/body fields. The body is observed only as the application reads
it (never pre-read or drained). Telemetry never blocks or fails a request.
"""
from __future__ import annotations

import logging
from time import monotonic

from .._body_stream import ObservedBodyStream
from .._capture import CapturePolicy, DEFAULT_STATUSES, FORBIDDEN_HEADERS, truncate
from .._ip_utils import _parse_trusted_proxies, _resolve_proxy_chain
from ..monitor import monitor as _monitor
from .._context import DEFAULT_SESSION_COOKIES, context_meta, session_from_cookies
from http.cookies import SimpleCookie

log = logging.getLogger("loguard.flask")

_USER_KEY = "loguard.user_id"
_SESSION_KEY = "loguard.session_id"
_WSGI_NO_PREFIX_HEADERS = frozenset({"content-type", "content-length"})


def _environ_header(environ, name: str) -> str | None:
    key = name.upper().replace("-", "_")
    return environ.get(key if name in _WSGI_NO_PREFIX_HEADERS else "HTTP_" + key)


class LoGuard:
    """Flask extension. Wraps ``app.wsgi_app``; works with ProxyFix and streaming responses."""

    def __init__(self, app=None, *, track_statuses=None, get_user_id=None, track_headers=None,
                 trusted_proxies=None, track_all=False, security_capture=False,
                 max_body_bytes=32768, max_json_depth=8, get_session_id=None, session_cookies=None):
        self._track_statuses = DEFAULT_STATUSES if track_statuses is None else frozenset(track_statuses)
        self._get_user_id = get_user_id
        self._get_session_id = get_session_id
        # Flask's default cookie session is re-signed on change -> not a stable id; opt in via session_cookies.
        self._session_cookies = tuple(session_cookies) if session_cookies else ()
        self._track_headers = tuple(dict.fromkeys(
            h.strip().lower() for h in (track_headers or ())
            if h.strip().lower() not in FORBIDDEN_HEADERS
        ))[:64]
        self._trusted_proxy_nets = _parse_trusted_proxies(trusted_proxies)
        self._track_all = bool(track_all)
        self._security_capture = bool(security_capture)
        self._policy = CapturePolicy(max_body_bytes=max_body_bytes, max_json_depth=max_json_depth)
        if app is not None:
            self.init_app(app)

    def init_app(self, app):
        inner = app.wsgi_app
        app.wsgi_app = lambda environ, start_response: self._wsgi(inner, environ, start_response)
        if self._get_user_id is not None or self._get_session_id is not None:
            app.after_request(self._remember_user)
        app.extensions["loguard"] = self
        return app

    # Runs inside the Flask request context: the only place the app's user is known.
    def _remember_user(self, response):
        try:
            from flask import request
            if self._get_user_id is not None:
                uid = self._get_user_id()
                if uid is not None and uid != "":
                    request.environ[_USER_KEY] = str(uid)[:128]
            if self._get_session_id is not None:
                sid = self._get_session_id()
                if sid:
                    request.environ[_SESSION_KEY] = str(sid)[:4096]
        except Exception:
            pass
        return response

    def _wsgi(self, inner, environ, start_response):
        started = monotonic()
        state = {"status": None}
        capture = None
        content_type = environ.get("CONTENT_TYPE", "") or ""
        if self._security_capture and self._policy.supports(content_type):
            stream = environ.get("wsgi.input")
            if stream is not None:
                expected = None
                try:
                    parsed = int(environ.get("CONTENT_LENGTH") or "")
                    expected = parsed if parsed >= 0 else None
                except (TypeError, ValueError):
                    pass
                try:
                    capture = ObservedBodyStream(stream, self._policy.max_body_bytes, expected)
                    environ["wsgi.input"] = capture
                except Exception:
                    capture = None

        def observed_start_response(status, headers, exc_info=None):
            try:
                state["status"] = int(str(status).split(" ", 1)[0])
            except (TypeError, ValueError):
                pass
            if exc_info is not None:
                return start_response(status, headers, exc_info)
            return start_response(status, headers)

        try:
            result = inner(environ, observed_start_response)
        except Exception:
            self._emit(environ, state["status"] or 500, started, capture, content_type)
            raise
        self._emit(environ, state["status"], started, capture, content_type)
        return result

    def _body_meta(self, capture, content_type):
        if not self._policy.supports(content_type):
            return {"body_unsupported_content_type": True}
        if capture is None:
            return {"body_unavailable": True}
        if capture.failed:
            return {"body_capture_error": True}
        if capture.unavailable:
            return {"body_unavailable": True}
        if capture.too_large:
            return {"body_too_large": True}
        if capture.complete:
            return self._policy.body(capture.captured(), content_type)
        return {"body_unavailable": True}

    def _emit(self, environ, status, started, capture, content_type):
        try:
            if status is None or not (
                self._security_capture or self._track_all or status in self._track_statuses
            ):
                return
            meta = {"method": environ.get("REQUEST_METHOD", ""),
                    "duration_ms": round((monotonic() - started) * 1000, 3)}
            headers = {}
            for name in self._track_headers:
                value = _environ_header(environ, name)
                if value is not None:
                    headers[name] = truncate(value, 512)
            if headers:
                meta["headers"] = headers
            if self._security_capture:
                meta.update(self._policy.raw_query((environ.get("QUERY_STRING") or "").encode("latin-1", "replace")))
                meta.update(self._body_meta(capture, content_type))
            sid = environ.get(_SESSION_KEY)
            if sid is None and self._session_cookies:
                jar = SimpleCookie()
                try:
                    jar.load(environ.get("HTTP_COOKIE", "") or "")
                except Exception:
                    pass
                sid = session_from_cookies(lambda n: jar[n].value if n in jar else None, self._session_cookies)
            meta.update(context_meta(sid, environ.get(_USER_KEY)))
            # REMOTE_ADDR is read after the app ran, so ProxyFix (if used) is already applied.
            ip = _resolve_proxy_chain(environ.get("REMOTE_ADDR") or "unknown",
                                      environ.get("HTTP_X_FORWARDED_FOR", ""), self._trusted_proxy_nets)
            event_type = "login_failed" if status == 401 else (
                "http_request" if self._security_capture else "http_error")
            _monitor.event_fire_and_forget(
                type=event_type, ip=ip, path=environ.get("PATH_INFO") or "/", status_code=status,
                user_id=environ.get(_USER_KEY), meta=meta,
            )
        except Exception:
            # Telemetry failures must not replace application results/errors.
            log.debug("HTTP telemetry could not be queued")
        finally:
            if capture is not None:
                capture.release()
