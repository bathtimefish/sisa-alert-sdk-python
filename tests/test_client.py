"""Unit tests against a real HTTP server on loopback (no external network).

Run: python -m unittest discover -s tests
"""

import json
import socket
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from sisa_alert_sdk import SisaAlertClient, SisaAlertError, __version__  # noqa: E402

# Shared test vector for every SISA alert SDK (computed with OpenSSL, not with this code):
#   printf '%s' "$BODY" | openssl dgst -sha256 -hmac "$KEY"
KEY = "whk_test_0123456789abcdef"
SU = "su_0196f3a1c2d37e5f8a9b0c1d2e3f4a5b"
ALERT = dict(
    situation_unit_id=SU,
    level="high",
    title="水位が警戒値を超えました",
    description="2.31 m（警戒値 2.00 m）",
)
VECTOR_BODY = (
    '{"situation_unit_id":"su_0196f3a1c2d37e5f8a9b0c1d2e3f4a5b","level":"high",'
    '"title":"水位が警戒値を超えました","description":"2.31 m（警戒値 2.00 m）"}'
)
VECTOR_SIGNATURE = "b912f64d4538f46572f74962abace5415b3ad21017794a12410a4fdc7b578225"

CREATED = {
    "alert_event_id": "ae_01a0933c8f1e7d2b9c4a5e6f7a8b9c0d",
    "status": "created",
    "auth_status": {"api_key": "verified", "hmac_signature": "verified"},
    "warnings": [],
    "cooldown_seconds": 60,
    "retry_after_seconds": None,
}


class Server:
    """Answers every POST with (status, content_type, body); records what it saw."""

    def __init__(self, status=200, body=CREATED, content_type="application/json", delay=0.0, headers=None):
        seen = self.seen = []
        payload = body if isinstance(body, bytes) else json.dumps(body).encode()

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                seen.append((self.path, dict(self.headers), self.rfile.read(length)))
                time.sleep(delay)
                try:
                    self.send_response(status)
                    self.send_header("Content-Type", content_type)
                    for key, value in (headers or {}).items():
                        self.send_header(key, value)
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                except OSError:
                    pass  # the client gave up (timeout test)

            def log_message(self, *args):
                pass

        self.httpd = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()


class ClientTest(unittest.TestCase):
    def test_signs_the_exact_bytes_on_the_wire(self):
        with Server() as server:
            result = SisaAlertClient(KEY, base_url=server.url).send_alert(**ALERT)
        self.assertEqual(result.status, "created")
        self.assertEqual(result.alert_event_id, CREATED["alert_event_id"])
        self.assertEqual(result.auth_status.hmac_signature, "verified")
        self.assertEqual(result.cooldown_seconds, 60)
        self.assertIsNone(result.retry_after_seconds)
        path, headers, body = server.seen[0]
        self.assertEqual(path, "/alert")
        self.assertEqual(body.decode("utf-8"), VECTOR_BODY)
        self.assertEqual(headers["X-Sisa-Signature-256"], f"sha256={VECTOR_SIGNATURE}")
        self.assertEqual(headers["Authorization"], f"Bearer {KEY}")
        self.assertEqual(headers["Content-Type"], "application/json")
        self.assertEqual(headers["User-Agent"], f"sisa-alert-sdk-python/{__version__}")

    def test_skipped_cooldown_is_not_an_error(self):
        body = dict(CREATED, alert_event_id=None, status="skipped_cooldown", retry_after_seconds=23)
        with Server(body=body) as server:
            result = SisaAlertClient(KEY, base_url=server.url).send_alert(**ALERT)
        self.assertEqual(result.status, "skipped_cooldown")
        self.assertIsNone(result.alert_event_id)
        self.assertEqual(result.retry_after_seconds, 23)

    def test_sign_false_omits_the_header(self):
        with Server() as server:
            SisaAlertClient(KEY, base_url=server.url, sign=False).send_alert(**ALERT)
        self.assertNotIn("X-Sisa-Signature-256", server.seen[0][1])

    def test_errors_carry_code_request_id_and_retryable(self):
        cases = [
            (401, "UNAUTHORIZED", False),
            (401, "WEBHOOK_SIGNATURE_MISSING", False),
            (410, "ORGANIZATION_CANCELED", False),
            (422, "VALIDATION_ERROR", False),
            (500, "INTERNAL_ERROR", True),
        ]
        for status, code, retryable in cases:
            body = {"error": {"code": code, "message": "x"}, "request_id": "req_1"}
            with Server(status=status, body=body) as server:
                with self.assertRaises(SisaAlertError) as caught:
                    SisaAlertClient(KEY, base_url=server.url).send_alert(**ALERT)
            error = caught.exception
            self.assertEqual((error.status, error.code, error.request_id), (status, code, "req_1"))
            self.assertEqual(error.retryable, retryable, status)

    def test_non_json_429_and_502_are_retryable(self):
        for status in (429, 502):
            with Server(status=status, body=b"<html>nope</html>", content_type="text/html") as server:
                with self.assertRaises(SisaAlertError) as caught:
                    SisaAlertClient(KEY, base_url=server.url).send_alert(**ALERT)
            self.assertEqual(caught.exception.status, status)
            self.assertIsNone(caught.exception.code)
            self.assertTrue(caught.exception.retryable)

    def test_a_2xx_that_is_not_an_alert_response_is_an_error(self):
        for body in (b"<html>captive portal</html>", b"[]", b'{"status":"weird"}'):
            with Server(body=body) as server:
                with self.assertRaises(SisaAlertError) as caught:
                    SisaAlertClient(KEY, base_url=server.url).send_alert(**ALERT)
            self.assertEqual(caught.exception.status, 200)

    def test_network_failure_and_timeout_are_retryable(self):
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()  # nothing listens here now
        with self.assertRaises(SisaAlertError) as caught:
            SisaAlertClient(KEY, base_url=f"http://127.0.0.1:{port}").send_alert(**ALERT)
        self.assertIsNone(caught.exception.status)
        self.assertTrue(caught.exception.retryable)
        self.assertIn("refused", str(caught.exception))

        with Server(delay=1.5) as server:
            started = time.monotonic()
            with self.assertRaises(SisaAlertError) as caught:
                SisaAlertClient(KEY, base_url=server.url, timeout=0.2).send_alert(**ALERT)
            self.assertLess(time.monotonic() - started, 1.2)
        self.assertIn("timed out", str(caught.exception))
        self.assertTrue(caught.exception.retryable)

    def test_does_not_follow_redirects(self):
        with Server() as target:
            with Server(status=307, body=b"", headers={"Location": target.url + "/alert"}) as server:
                with self.assertRaises(SisaAlertError) as caught:
                    SisaAlertClient(KEY, base_url=server.url).send_alert(**ALERT)
            self.assertEqual(caught.exception.status, 307)
            self.assertEqual(len(target.seen), 0)

    def test_invalid_input_is_a_value_error_before_any_network_call(self):
        with Server() as server:
            client = SisaAlertClient(KEY, base_url=server.url)
            bad = [
                dict(ALERT, situation_unit_id=""),
                dict(ALERT, level="urgent"),
                dict(ALERT, level="High"),
                dict(ALERT, title=""),
                dict(ALERT, title=123),
                dict(ALERT, title="あ" * 256),
                dict(ALERT, description=""),
                dict(ALERT, description="あ" * 1001),
            ]
            for kwargs in bad:
                with self.assertRaises(ValueError, msg=str(kwargs)[:60]):
                    client.send_alert(**kwargs)
            self.assertEqual(len(server.seen), 0)
            # the limits count characters like the server (emoji = 1)
            client.send_alert(**dict(ALERT, title="🚨" * 255, description="🚨" * 1000))
            self.assertEqual(len(server.seen), 1)

    def test_constructor(self):
        for kwargs in (
            dict(api_key=""),
            dict(api_key=KEY, base_url="http://example.com"),
            dict(api_key=KEY, base_url="ftp://example.com"),
            dict(api_key=KEY, timeout=0),
        ):
            with self.assertRaises(ValueError, msg=str(kwargs)):
                SisaAlertClient(**kwargs)
        SisaAlertClient(KEY)
        SisaAlertClient(KEY, base_url="http://localhost:8000/")

    def test_the_key_does_not_leak(self):
        client = SisaAlertClient(KEY)
        self.assertNotIn(KEY, repr(client))
        self.assertNotIn(KEY, str(client))
        with Server(status=401, body={"error": {"code": "UNAUTHORIZED", "message": "x"}}) as server:
            with self.assertRaises(SisaAlertError) as caught:
                SisaAlertClient(KEY, base_url=server.url).send_alert(**ALERT)
        error = caught.exception
        self.assertNotIn(KEY, f"{error!r} {error} {error.__dict__}")

    def test_version_matches_pyproject(self):
        text = (Path(__file__).resolve().parents[1] / "pyproject.toml").read_text()
        self.assertIn(f'version = "{__version__}"', text)


if __name__ == "__main__":
    unittest.main()
