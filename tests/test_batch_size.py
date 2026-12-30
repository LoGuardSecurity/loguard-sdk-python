"""Ingest refuses requests over 1 MiB: a burst of large bodies must not cost the whole batch."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from loguard.monitor import _Monitor

LIMIT = 1024 * 1024


def test_large_and_unencodable_events_do_not_cost_others_delivery():
    got: list[dict] = []
    sizes: list[int] = []

    class Ingest(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            sizes.append(len(body))
            code = 413 if len(body) > LIMIT else 200
            if code == 200:
                got.extend(json.loads(body)["events"])
            self.send_response(code)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Ingest)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monitor = _Monitor()
    monitor.init(api_key="k", base_url=f"http://127.0.0.1:{server.server_port}", allow_insecure_transport=True)
    base = {"type": "http_request", "ip": "192.0.2.1", "path": "/a", "status_code": 200}
    cycle: dict = {}
    cycle["self"] = cycle
    try:
        monitor.event_fire_and_forget(**base, meta=cycle)
        for i in range(60):
            monitor.event_fire_and_forget(**base, meta={"n": i, "body": {"a": "x" * 32000}})
        assert monitor.shutdown(timeout=20)
    finally:
        server.shutdown()
        server.server_close()
    assert sorted(e["meta"]["n"] for e in got) == list(range(60))
    assert max(sizes) < LIMIT
    assert monitor.delivery_stats["failed_batches"] == 1
