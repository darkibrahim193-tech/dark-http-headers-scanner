"""Tests: full scan against controlled LOCAL test servers.

Note: the scanner blocks localhost by design (SSRF protection), so the
fetch/redirect logic is tested with the hop-validator patched to allow
the local test server — while test_validator.py separately proves that
unpatched scans of localhost/private IPs are refused.
"""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from app.scanner import ScanError, scan_url
from .test_analyzer import GOOD

BAD = {}  # no security headers at all


def make_server(headers_map, redirect_to=None):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if redirect_to and self.path == "/redir":
                self.send_response(302)
                self.send_header("Location", redirect_to)
                self.end_headers()
                return
            if redirect_to and self.path == "/loop":
                self.send_response(302)
                self.send_header("Location", "/loop")
                self.end_headers()
                return
            self.send_response(200)
            for k, v in headers_map.items():
                self.send_header(k, v)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html>ok</html>")

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


@pytest.fixture()
def allow_localhost(monkeypatch):
    """Patch hop validation so local test servers are reachable."""
    import app.scanner.scanner as mod
    orig = mod._validate_hop
    monkeypatch.setattr(mod, "_validate_hop",
                        lambda u: u if u.startswith("http://127.0.0.1") else orig(u))
    yield


def test_scan_good_headers_local(allow_localhost):
    srv = make_server(GOOD)
    try:
        result = scan_url(f"http://127.0.0.1:{srv.server_address[1]}/")
    finally:
        srv.shutdown()
    assert result["status_code"] == 200
    assert result["is_https"] is False
    assert result["missing_headers"] == []
    # good headers (90 after HTTP penalty) — HSTS n/a on plain HTTP
    assert result["score"] == 90
    assert result["grade"] == "A"
    # The test server discloses its own Server header — correctly detected
    assert result["server"] and "BaseHTTP" in result["server"]


def test_scan_no_headers_local(allow_localhost):
    srv = make_server(BAD)
    try:
        result = scan_url(f"http://127.0.0.1:{srv.server_address[1]}/")
    finally:
        srv.shutdown()
    assert result["score"] == 0
    assert result["grade"] == "F"
    # 8 missing — HSTS is "n/a" on plain HTTP, not "missing"
    assert len(result["missing_headers"]) == 8
    assert "Strict-Transport-Security" not in result["missing_headers"]
    assert result["findings"]


def test_scan_redirect_followed(allow_localhost):
    srv = make_server(GOOD)
    port = srv.server_address[1]
    try:
        result = scan_url(f"http://127.0.0.1:{port}/redir")
    finally:
        srv.shutdown()
    # redirect_to is None here -> /redir returns 200 with GOOD headers
    assert result["status_code"] == 200


def test_scan_redirect_chain(allow_localhost):
    srv = make_server(GOOD, redirect_to="/")
    port = srv.server_address[1]
    try:
        result = scan_url(f"http://127.0.0.1:{port}/redir")
    finally:
        srv.shutdown()
    assert result["status_code"] == 200
    assert result["redirect_count"] == 1
    assert result["redirects"][0]["status"] == 302


def test_scan_redirect_loop_limited(allow_localhost):
    srv = make_server(GOOD, redirect_to="/loop")
    port = srv.server_address[1]
    try:
        with pytest.raises(ScanError, match="Too many redirects"):
            scan_url(f"http://127.0.0.1:{port}/loop")
    finally:
        srv.shutdown()


def test_scan_localhost_blocked_unpatched():
    with pytest.raises(ScanError):
        scan_url("http://127.0.0.1:9/")


def test_scan_invalid_url_blocked():
    with pytest.raises(ScanError):
        scan_url("ftp://example.com")


def test_dns_rebinding_blocked(monkeypatch):
    import socket
    orig = socket.getaddrinfo

    def fake_getaddrinfo(host, *a, **k):
        if host == "rebind.example.com":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.9", 0))]
        return orig(host, *a, **k)

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    with pytest.raises(ScanError, match="blocked"):
        scan_url("http://rebind.example.com/")
