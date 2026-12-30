"""Session / account context for LoGuard entity analytics (SDK >= 2.4).

The detector correlates IP, session, account and device. Raw values never leave the application: the SDK sends
`meta["ctx"] = "s=<hex>; a=<hex>"` where each value is HMAC-SHA256(key, value) truncated to 128 bits. The key is
derived from the project API key (stable per project, unknown to anyone without the key) unless
LOGUARD_CONTEXT_KEY is set explicitly.

Session source, in order: a `get_session_id` callable supplied by the application, else the first present cookie
among `session_cookies` (defaults cover Django, PHP, Java, Express, Laravel, Rails). Cookie-based Flask sessions
re-sign the cookie on every change, so they are NOT used by default; pass get_session_id for Flask.
"""
from __future__ import annotations

import hashlib
import hmac
import os

DEFAULT_SESSION_COOKIES = ("sessionid", "PHPSESSID", "JSESSIONID", "connect.sid", "laravel_session",
                           "_session_id", "ASP.NET_SessionId")
_MAX_RAW = 4096


def _key() -> bytes | None:
    explicit = os.environ.get("LOGUARD_CONTEXT_KEY", "").strip()
    if explicit:
        return hashlib.sha256(("ctx|" + explicit).encode()).digest()
    try:
        from .monitor import monitor
        api_key = getattr(monitor, "_api_key", None)
    except Exception:
        api_key = None
    if not api_key:
        return None
    return hashlib.sha256(("lg-ctx-v1|" + api_key).encode()).digest()


def keyed_hash(kind: str, value) -> str | None:
    if value is None:
        return None
    s = str(value)
    if not s or len(s) > _MAX_RAW:
        return None
    k = _key()
    if k is None:
        return None
    return hmac.new(k, f"{kind}|{s}".encode("utf-8", "replace"), hashlib.sha256).hexdigest()[:32]


def context_meta(session_raw=None, account_raw=None) -> dict:
    """-> {"ctx": "s=<hex>; a=<hex>"} or {} ; never raises."""
    try:
        parts = []
        s = keyed_hash("s", session_raw)
        if s:
            parts.append(f"s={s}")
        a = keyed_hash("a", account_raw)
        if a:
            parts.append(f"a={a}")
        return {"ctx": "; ".join(parts)} if parts else {}
    except Exception:
        return {}


def session_from_cookies(get_cookie, names=DEFAULT_SESSION_COOKIES):
    """get_cookie(name) -> value or None."""
    for n in names:
        try:
            v = get_cookie(n)
        except Exception:
            v = None
        if v:
            return v
    return None
