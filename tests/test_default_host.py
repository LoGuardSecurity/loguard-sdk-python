"""Events are accepted only by api.loguard.org; the website host must never be the default again."""
from importlib import import_module


def test_default_base_url_is_api_host():
    assert import_module("loguard.monitor")._DEFAULT_BASE_URL == "https://api.loguard.org"
