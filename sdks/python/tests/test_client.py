"""Tests against a small fake server; no Spiderfootplus binary needed.

Run from sdks/python:  python -m unittest discover -s tests
"""

import json
import os
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from spiderfootplus_client import ApiError, Client  # noqa: E402

TOKEN = "t0ken"
EVENTS = [{"id": str(i), "event_type": "INTERNET_NAME", "data": f"h{i}.example.com"} for i in range(5)]


class Fake(BaseHTTPRequestHandler):
    polls = 0
    seen = []

    def log_message(self, *a):
        pass

    def _send(self, status, body=None, ctype="application/json"):
        raw = b"" if body is None else (body if isinstance(body, bytes) else json.dumps(body).encode())
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _route(self, method):
        u = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length)) if length else None
        Fake.seen.append((method, u.path, q, body))
        if self.headers.get("Authorization") != f"Bearer {TOKEN}":
            return self._send(401, {"error": "missing or invalid bearer token"})
        p = u.path
        if p == "/api/version":
            return self._send(200, {"name": "spiderfootplus", "version": "0.7.0"})
        if p == "/api/scans" and method == "POST":
            return self._send(201, {"id": "s1", "status": "RUNNING"})
        if p == "/api/scans" and method == "GET":
            return self._send(200, [{"id": "s1", "status": "FINISHED"}])
        if p == "/api/scans/s1":
            Fake.polls += 1
            return self._send(200, {"id": "s1", "status": "FINISHED" if Fake.polls >= 3 else "RUNNING"})
        if p == "/api/scans/nope":
            return self._send(404, {"error": "scan not found"})
        if p == "/api/scans/s1/events":
            off, lim = int(q.get("offset", 0)), int(q.get("limit", 500))
            return self._send(200, EVENTS[off : off + lim])
        if p == "/api/scans/s1/false-positives" and method == "PUT":
            return self._send(200, {"changed": len(body["events"]), "findings": 0})
        if p == "/api/scans/s1/export":
            return self._send(200, b"id,type\n", "text/csv")
        if p == "/api/keys/shodan" and method == "DELETE":
            return self._send(204)
        if p == "/api/scans/s1/stream":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            for e in EVENTS[:2]:
                self.wfile.write(f"event: event\ndata: {json.dumps(e)}\n\n".encode())
            self.wfile.write(b": keep-alive\n\n")
            self.wfile.write(b'event: resync\ndata: {"missed":3}\n\n')
            return
        return self._send(404, {"error": "no route"})

    def do_GET(self):
        self._route("GET")

    def do_POST(self):
        self._route("POST")

    def do_PUT(self):
        self._route("PUT")

    def do_DELETE(self):
        self._route("DELETE")


class ClientTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Fake)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def setUp(self):
        Fake.polls = 0
        Fake.seen = []
        self.c = Client(self.url, token=TOKEN)

    def test_sends_bearer_token(self):
        self.assertEqual(self.c.version()["version"], "0.7.0")

    def test_bad_token_is_api_error(self):
        with self.assertRaises(ApiError) as cm:
            Client(self.url, token="wrong").version()
        self.assertEqual(cm.exception.status, 401)
        self.assertIn("bearer token", cm.exception.message)

    def test_404_carries_server_message(self):
        with self.assertRaises(ApiError) as cm:
            self.c.scan("nope")
        self.assertEqual((cm.exception.status, cm.exception.message), (404, "scan not found"))

    def test_start_scan_sends_only_given_fields(self):
        self.c.start_scan("example.com", use_case="passive")
        _, path, _, body = Fake.seen[-1]
        self.assertEqual((path, body), ("/api/scans", {"target": "example.com", "use_case": "passive"}))

    def test_wait_polls_until_done(self):
        s = self.c.wait("s1", poll=0.01)
        self.assertEqual(s["status"], "FINISHED")
        self.assertEqual(Fake.polls, 3)

    def test_wait_times_out(self):
        with self.assertRaises(TimeoutError):
            self.c.wait("s1", poll=0.01, timeout=0)

    def test_iter_events_pages(self):
        got = list(self.c.iter_events("s1", page_size=2))
        self.assertEqual([e["id"] for e in got], ["0", "1", "2", "3", "4"])
        offsets = [q["offset"] for _, p, q, _ in Fake.seen if p.endswith("/events")]
        self.assertEqual(offsets, ["0", "2", "4"])

    def test_events_drops_unset_query_params(self):
        self.c.events("s1")
        self.assertNotIn("type", Fake.seen[-1][2])
        self.assertNotIn("after", Fake.seen[-1][2])

    def test_events_sends_the_cursor(self):
        self.c.events("s1", limit=2, after="1")
        self.assertEqual(Fake.seen[-1][2]["after"], "1")

    def test_scans_pages_only_when_asked(self):
        self.assertEqual(self.c.scans()[0]["id"], "s1")
        self.assertEqual(Fake.seen[-1][2], {})
        self.c.scans(limit=50, offset=100)
        self.assertEqual(Fake.seen[-1][2], {"limit": "50", "offset": "100"})

    def test_marks_false_positives(self):
        self.assertEqual(self.c.mark_false_positives("s1", ["e1", "e2"])["changed"], 2)
        self.assertEqual(Fake.seen[-1][3], {"events": ["e1", "e2"], "false_positive": True})
        self.c.mark_false_positives("s1", ["e1"], false_positive=False)
        self.assertIs(Fake.seen[-1][3]["false_positive"], False)

    def test_scan_options_are_sent_only_when_given(self):
        self.c.start_scan("example.com")
        self.assertNotIn("options", Fake.seen[-1][3])
        self.c.start_scan("example.com", options={"port_scan": {"ports": "80"}})
        self.assertEqual(Fake.seen[-1][3]["options"], {"port_scan": {"ports": "80"}})

    def test_export_returns_bytes(self):
        self.assertEqual(self.c.export("s1", "csv"), b"id,type\n")

    def test_204_returns_none(self):
        self.assertIsNone(self.c.delete_key("shodan"))

    def test_stream_parses_sse(self):
        got = list(self.c.stream("s1"))
        # Two live events, then a resync: the rest come from the stored events, each once.
        self.assertEqual([e["id"] for e in got], ["0", "1", "2", "3", "4"])


if __name__ == "__main__":
    unittest.main()
