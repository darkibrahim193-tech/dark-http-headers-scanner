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
    """Patch hop validation so local test servers are reachable.

    Returns a ValidatedURL pinned to 127.0.0.1, exactly like real
    validation returns validated IPs for connection pinning.
    """
    from urllib.parse import urlparse

    import app.scanner.scanner as mod
    from app.scanner.validator import ValidatedURL

    orig = mod._validate_hop_detailed

    def fake(u, deadline=None, **kwargs):
        if u.startswith("http://127.0.0.1"):
            parsed = urlparse(u)
            return ValidatedURL(
                url=u, scheme="http", hostname="127.0.0.1",
                port=parsed.port or 80, explicit_port=parsed.port is not None,
                ips=("127.0.0.1",), is_ip_literal=True,
            )
        return orig(u)

    monkeypatch.setattr(mod, "_validate_hop_detailed", fake)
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
    # good headers, plain HTTP capped at 79/C (Phase 04) — HSTS n/a
    assert result["score"] == 79
    assert result["grade"] == "C"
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
        with pytest.raises(ScanError, match="Redirect loop") as exc:
            scan_url(f"http://127.0.0.1:{port}/loop")
        assert exc.value.code == "redirect_loop"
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


# ----------------------------------------------------------------------
# Phase 02 — scanner engine upgrade tests.
# Controlled local servers and mocks only; no public websites.
# ----------------------------------------------------------------------
import math
import socket
import ssl
import subprocess
import time

import app.scanner.scanner as scanner_mod
from app.scanner.validator import ValidatedURL


def make_custom_server(handler_fn):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            handler_fn(self)

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def local_validated(url):
    from urllib.parse import urlparse
    parsed = urlparse(url)
    return ValidatedURL(
        url=url, scheme=parsed.scheme, hostname=parsed.hostname,
        port=parsed.port or (443 if parsed.scheme == "https" else 80),
        explicit_port=parsed.port is not None,
        ips=("127.0.0.1",), is_ip_literal=False,
    )


# 1/21/22. Normal HTTP, JSON serialization, backward compatibility
def test_phase02_normal_http_json_and_compat(allow_localhost):
    srv = make_server(GOOD)
    try:
        url = f"http://127.0.0.1:{srv.server_address[1]}/"
        result = scan_url(url)                    # old call shape
        result2 = scan_url(url, 5)                # positional timeout
        result3 = scan_url(url, timeout=5)        # keyword timeout
    finally:
        srv.shutdown()
    for r in (result, result2, result3):
        assert r["status_code"] == 200
        json.dumps(r)  # must stay JSON-serializable
    for field in ("target_url", "final_url", "scan_time", "status_code",
                  "is_https", "elapsed_ms", "redirects", "redirect_count",
                  "server", "headers", "present_headers", "missing_headers",
                  "misconfigured_headers", "score", "grade", "grade_label",
                  "deductions", "breakdown", "findings", "raw_headers"):
        assert field in result, field
    assert result["body_downloaded"] is False
    assert result["https_downgrade"] is False


# 3. Large response body must not fail the scan
def test_phase02_large_body_ok(allow_localhost):
    def handler(h):
        body = b"x" * (3 * 1024 * 1024)
        h.send_response(200)
        for k, v in GOOD.items():
            h.send_header(k, v)
        h.send_header("Content-Length", str(len(body)))
        h.end_headers()
        try:
            h.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    srv = make_custom_server(handler)
    try:
        result = scan_url(f"http://127.0.0.1:{srv.server_address[1]}/")
    finally:
        srv.shutdown()
    assert result["status_code"] == 200
    assert result["content_length"] == 3 * 1024 * 1024
    assert result["body_downloaded"] is False


# 4/5. Missing / malformed Content-Length
@pytest.mark.parametrize("cl_value", [None, "abc", "-5", "12.5"])
def test_phase02_content_length_missing_or_malformed(allow_localhost, cl_value):
    def handler(h):
        h.send_response(200)
        h.send_header("Content-Type", "text/html")
        if cl_value is not None:
            h.send_header("Content-Length", cl_value)
        h.end_headers()
        try:
            h.wfile.write(b"<html>ok</html>")
        except (BrokenPipeError, ConnectionResetError):
            pass

    srv = make_custom_server(handler)
    try:
        result = scan_url(f"http://127.0.0.1:{srv.server_address[1]}/")
    finally:
        srv.shutdown()
    assert result["status_code"] == 200
    assert result["content_length"] is None


# Duplicate headers preserved as pairs
def test_phase02_duplicate_headers_preserved(allow_localhost):
    def handler(h):
        h.send_response(200)
        h.send_header("X-Frame-Options", "DENY")
        h.send_header("X-Frame-Options", "SAMEORIGIN")
        h.send_header("Content-Length", "2")
        h.end_headers()
        h.wfile.write(b"ok")

    srv = make_custom_server(handler)
    try:
        result = scan_url(f"http://127.0.0.1:{srv.server_address[1]}/")
    finally:
        srv.shutdown()
    pairs = [p for p in result["raw_header_pairs"]
             if p[0].lower() == "x-frame-options"]
    assert pairs == [["X-Frame-Options", "DENY"],
                     ["X-Frame-Options", "SAMEORIGIN"]]


# 6/8. Slow response -> read timeout (total deadline)
def test_phase02_slow_response_read_timeout(allow_localhost):
    def handler(h):
        time.sleep(1.0)
        try:
            h.send_response(200)
            h.end_headers()
        except (BrokenPipeError, ConnectionResetError):
            pass

    srv = make_custom_server(handler)
    try:
        with pytest.raises(ScanError) as exc:
            scan_url(f"http://127.0.0.1:{srv.server_address[1]}/", timeout=0.2)
    finally:
        srv.shutdown()
    assert exc.value.code in ("read_timeout", "scan_timeout")


# 7. Connection timeout (mocked)
def test_phase02_connection_timeout(monkeypatch):
    def boom(address, timeout=None):
        raise socket.timeout("timed out")

    monkeypatch.setattr(socket, "create_connection", boom)
    validated = ValidatedURL(
        url="http://example.com/", scheme="http", hostname="example.com",
        port=80, explicit_port=False, ips=("93.184.216.34",),
        is_ip_literal=False,
    )
    with pytest.raises(ScanError) as exc:
        scanner_mod._safe_get(validated, timeout=5)
    assert exc.value.code == "connection_timeout"


def test_phase02_connection_refused(monkeypatch):
    def boom(address, timeout=None):
        raise ConnectionRefusedError("refused")

    monkeypatch.setattr(socket, "create_connection", boom)
    validated = ValidatedURL(
        url="http://example.com/", scheme="http", hostname="example.com",
        port=80, explicit_port=False, ips=("93.184.216.34",),
        is_ip_literal=False,
    )
    with pytest.raises(ScanError) as exc:
        scanner_mod._safe_get(validated, timeout=5)
    assert exc.value.code == "connection_refused"


# 19. Resource cleanup even when the response read fails
def test_phase02_resource_cleanup_on_error(monkeypatch):
    closed = []

    class FakeSock:
        def settimeout(self, _t):
            pass

        def close(self):
            closed.append("sock")

    class FakeConn:
        def __init__(self, host, port, timeout=None):
            self.sock = None

        def putrequest(self, *a, **k):
            pass

        def putheader(self, *a):
            pass

        def endheaders(self):
            pass

        def getresponse(self):
            raise socket.timeout("slow")

        def close(self):
            closed.append("conn")

    monkeypatch.setattr(socket, "create_connection",
                        lambda address, timeout=None: FakeSock())
    monkeypatch.setattr(scanner_mod.http.client, "HTTPConnection", FakeConn)
    validated = ValidatedURL(
        url="http://example.com/", scheme="http", hostname="example.com",
        port=80, explicit_port=False, ips=("93.184.216.34",),
        is_ip_literal=False,
    )
    with pytest.raises(ScanError) as exc:
        scanner_mod._safe_get(validated, timeout=5)
    assert exc.value.code == "read_timeout"
    assert closed == ["conn"]


# Malformed HTTP response
def test_phase02_malformed_response(allow_localhost):
    import socket as _socket
    listener = _socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]

    def serve():
        conn, _ = listener.accept()
        conn.recv(4096)
        conn.sendall(b"THIS IS NOT HTTP\r\n\r\n")
        conn.close()
        listener.close()

    threading.Thread(target=serve, daemon=True).start()
    with pytest.raises(ScanError) as exc:
        scan_url(f"http://127.0.0.1:{port}/")
    assert exc.value.code == "malformed_response"


# 10/11/12. Every redirect status, relative + scheme-relative
@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_phase02_each_redirect_status(allow_localhost, status):
    def handler(h):
        if h.path == "/start":
            h.send_response(status)
            h.send_header("Location", "/final")
            h.end_headers()
            return
        h.send_response(200)
        for k, v in GOOD.items():
            h.send_header(k, v)
        h.send_header("Content-Length", "2")
        h.end_headers()
        h.wfile.write(b"ok")

    srv = make_custom_server(handler)
    try:
        result = scan_url(f"http://127.0.0.1:{srv.server_address[1]}/start")
    finally:
        srv.shutdown()
    assert result["status_code"] == 200
    assert result["redirects"][0]["status"] == status
    assert result["final_url"].endswith("/final")


def test_phase02_scheme_relative_redirect(allow_localhost):
    srv_holder = {}

    def handler(h):
        if h.path == "/start":
            h.send_response(302)
            h.send_header(
                "Location",
                f"//127.0.0.1:{srv_holder['port']}/final",
            )
            h.end_headers()
            return
        h.send_response(200)
        h.send_header("Content-Length", "2")
        h.end_headers()
        h.wfile.write(b"ok")

    srv = make_custom_server(handler)
    srv_holder["port"] = srv.server_address[1]
    try:
        result = scan_url(f"http://127.0.0.1:{srv.server_address[1]}/start")
    finally:
        srv.shutdown()
    assert result["status_code"] == 200
    assert result["redirect_count"] == 1


# 14. Redirect limit exceeded (chain of distinct URLs, no loop)
def test_phase02_redirect_limit(allow_localhost):
    def handler(h):
        n = int(h.path.strip("/") or 0)
        h.send_response(302)
        h.send_header("Location", f"/{n + 1}")
        h.end_headers()

    srv = make_custom_server(handler)
    try:
        with pytest.raises(ScanError) as exc:
            scan_url(f"http://127.0.0.1:{srv.server_address[1]}/0")
    finally:
        srv.shutdown()
    assert exc.value.code == "redirect_limit"


# 15. Missing Location header -> final response + warning
def test_phase02_missing_location(allow_localhost):
    def handler(h):
        h.send_response(302)
        h.send_header("Content-Length", "0")
        h.end_headers()

    srv = make_custom_server(handler)
    try:
        result = scan_url(f"http://127.0.0.1:{srv.server_address[1]}/")
    finally:
        srv.shutdown()
    assert result["status_code"] == 302
    assert result["redirect_count"] == 0
    assert any("Location" in w for w in result["warnings"])


# 16/18. Invalid / unsafe redirect destination
@pytest.mark.parametrize("location,code", [
    ("ftp://example.com/file", "invalid_redirect"),
    ("http://127.0.0.2/admin", "blocked_destination"),
    ("http://169.254.169.254/latest/meta-data/", "blocked_destination"),
    ("https://exa mple.com/", "invalid_redirect"),
])
def test_phase02_invalid_redirect_destination(allow_localhost, location, code):
    def handler(h):
        h.send_response(302)
        h.send_header("Location", location)
        h.end_headers()

    srv = make_custom_server(handler)
    try:
        with pytest.raises(ScanError) as exc:
            scan_url(f"http://127.0.0.1:{srv.server_address[1]}/")
    finally:
        srv.shutdown()
    assert exc.value.code == code


# 17. HTTPS-to-HTTP downgrade recorded + finding (mocked hops)
def test_phase02_https_downgrade(monkeypatch):
    hops = [
        ValidatedURL(url="https://example.com/", scheme="https",
                     hostname="example.com", port=443, explicit_port=False,
                     ips=("93.184.216.34",), is_ip_literal=False),
        ValidatedURL(url="http://example.com/", scheme="http",
                     hostname="example.com", port=80, explicit_port=False,
                     ips=("93.184.216.34",), is_ip_literal=False),
    ]
    responses = [
        scanner_mod._Response(301, [("Location", "http://example.com/")]),
        scanner_mod._Response(200, [("Content-Type", "text/html")]),
    ]
    monkeypatch.setattr(scanner_mod, "_validate_hop_detailed",
                        lambda url, deadline=None, **kwargs: hops.pop(0))
    monkeypatch.setattr(scanner_mod, "_safe_get",
                        lambda validated, deadline, **kwargs: responses.pop(0))
    result = scan_url("https://example.com/")
    assert result["https_downgrade"] is True
    assert result["redirects"][0]["https_downgrade"] is True
    assert any(f["title"] == "HTTPS downgrade redirect"
               for f in result["findings"])
    assert result["is_https"] is False


# 20. Invalid timeout values
@pytest.mark.parametrize("bad", [0, -1, -0.5, math.nan, math.inf,
                                 -math.inf, "10", None, True, 121, 10000])
def test_phase02_invalid_timeout(bad):
    with pytest.raises(ScanError) as exc:
        scan_url("https://example.com/", timeout=bad)
    assert exc.value.code == "invalid_timeout"


# 2/9. Real local HTTPS with a controlled test certificate:
# success when the test CA is trusted, failure when it is not.
def _make_test_cert(tmp_path):
    cert = tmp_path / "cert.pem"
    key = tmp_path / "key.pem"
    proc = subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048",
         "-keyout", str(key), "-out", str(cert), "-days", "1", "-nodes",
         "-subj", "/CN=localhost",
         "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"],
        capture_output=True, timeout=30,
    )
    if proc.returncode != 0:
        pytest.skip("openssl test certificate generation unavailable")
    return str(cert), str(key)


def _https_server(cert, key):
    def handler(h):
        h.send_response(200)
        for k, v in GOOD.items():
            h.send_header(k, v)
        h.send_header("Content-Length", "2")
        h.end_headers()
        h.wfile.write(b"ok")

    srv = make_custom_server(handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    return srv


def test_phase02_https_controlled_certificate(tmp_path, monkeypatch):
    cert, key = _make_test_cert(tmp_path)
    srv = _https_server(cert, key)
    port = srv.server_address[1]
    url = f"https://localhost:{port}/"
    monkeypatch.setattr(
        scanner_mod, "_validate_hop_detailed",
        lambda u, deadline=None, **kwargs: local_validated(url),
    )
    # Trust ONLY the controlled test certificate (verification stays on).
    real_create = ssl.create_default_context
    monkeypatch.setattr(
        ssl, "create_default_context",
        lambda *a, **k: real_create(cafile=cert),
    )
    try:
        result = scan_url(url)
    finally:
        srv.shutdown()
    assert result["status_code"] == 200
    assert result["is_https"] is True
    assert result["score"] == 100


def test_phase02_https_untrusted_certificate_fails(tmp_path, monkeypatch):
    cert, key = _make_test_cert(tmp_path)
    srv = _https_server(cert, key)
    port = srv.server_address[1]
    url = f"https://localhost:{port}/"
    monkeypatch.setattr(
        scanner_mod, "_validate_hop_detailed",
        lambda u, deadline=None, **kwargs: local_validated(url),
    )
    try:
        with pytest.raises(ScanError) as exc:
            scan_url(url)
    finally:
        srv.shutdown()
    assert exc.value.code == "tls_verification_failed"
