"""Tests for http-diff-check CLI and ETag/304 + HTML noise ratio analyzer."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from http_diff_check.checker import check_url
from http_diff_check.cli import main


@pytest.fixture
def local_server():
    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/cached":
                if self.headers.get("If-None-Match") == '"v1"':
                    self.send_response(304)
                    self.send_header("ETag", '"v1"')
                    self.end_headers()
                    return
                body = (
                    b"<html><head><script>" + (b"var x=1;" * 80) + b"</script></head>"
                    b"<body><!-- comment --><p>Updated 2 minutes ago csrf_token=abcdef123456</p>"
                    b"<a href='https://x.com/?utm_source=test'>Buy</a>"
                    b"<p>Pro Plan $49/month</p></body></html>"
                )
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("ETag", '"v1"')
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            body = b"<html><body><p>Plain uncached page</p></body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{srv.server_address[1]}"
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=2)


def test_detects_etag_304_and_high_noise(local_server: str) -> None:
    rep = check_url(f"{local_server}/cached", allow_private=True)
    assert rep.ok is True
    assert rep.initial_status == 200
    assert rep.conditional_status == 304
    assert rep.supports_304 is True
    assert rep.noise_ratio > 0.70
    assert rep.noise_tags_count >= 1
    assert rep.comments_count == 1
    assert rep.volatile_timestamps >= 1
    assert rep.volatile_nonces >= 1
    assert rep.tracking_params == 1
    assert rep.false_alarm_risk in ("MEDIUM", "HIGH")


def test_blocks_ssrf_by_default() -> None:
    for url in ("http://127.0.0.1/admin", "http://169.254.169.254/latest/meta-data/", "file:///etc/passwd"):
        rep = check_url(url)
        assert rep.ok is False
        assert rep.error is not None


def test_cli_json_and_schedule_apify(local_server: str, capsys: pytest.CaptureFixture[str]) -> None:
    code = main([f"{local_server}/cached", "--allow-private", "--json", "--schedule-apify"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["results"][0]["supports_304"] is True
    assert "aditya.mulawarman/batch-http-change-monitor" in payload["apify"]["actorUrl"]
    assert "mcp.apify.com" in payload["apify"]["hostedMcpUrl"]
