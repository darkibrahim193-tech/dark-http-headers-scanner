"""Tests: Flask API endpoints + rate limiting + homepage."""
import pytest

from app import create_app


@pytest.fixture()
def client():
    import app.routes as routes
    routes._limiter.clear()
    app = create_app({"TESTING": True})
    return app.test_client()


def test_homepage_loads(client):
    resp = client.get("/")
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert "DARK HTTP SECURITY HEADERS SCANNER" in html
    assert "urlInput" in html
    assert "scanForm" in html
    assert "About Developer" in html
    assert "DARK IBRAHIM" in html


def test_health_endpoint(client):
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.get_json()["version"] == "4.0.4"


def test_api_scan_missing_url(client):
    resp = client.post("/api/scan", json={})
    assert resp.status_code == 400


def test_api_scan_blocked_url(client):
    resp = client.post("/api/scan", json={"url": "http://127.0.0.1/admin"})
    assert resp.status_code == 400
    assert "error" in resp.get_json()


def test_api_scan_invalid_scheme(client):
    resp = client.post("/api/scan", json={"url": "ftp://example.com"})
    assert resp.status_code == 400


def test_report_bad_format(client):
    resp = client.get("/report/xml?url=https://example.com")
    assert resp.status_code == 400


def test_report_missing_url_param(client):
    resp = client.get("/report/json")
    assert resp.status_code == 400


def test_rate_limit_scans(client, monkeypatch):
    # Patch scan to avoid real network calls, then hammer the endpoint.
    import app.routes as routes
    routes._hits.clear()
    monkeypatch.setattr(routes, "scan_url", lambda url, **kwargs: {"target_url": url, "score": 100})
    monkeypatch.setattr(routes, "validate_url", lambda url: (True, None, url))
    for _ in range(10):
        assert client.post("/api/scan", json={"url": "https://example.com"}).status_code == 200
    resp = client.post("/api/scan", json={"url": "https://example.com"})
    assert resp.status_code == 429
    assert "Rate limit" in resp.get_json()["error"]


def test_404_json(client):
    resp = client.get("/no-such-page")
    assert resp.status_code == 404
    assert resp.get_json()["error"] == "Not found."


# Phase 06 — report endpoint: reuse result, headers, errors.
from .test_reports import sample_result


@pytest.mark.parametrize("fmt,content_type", [
    ("json", "application/json"),
    ("txt", "text/plain"),
    ("html", "text/html"),
    ("pdf", "application/pdf"),
])
def test_report_post_reuses_result_no_rescan(client, monkeypatch,
                                            fmt, content_type):
    import app.routes as routes

    def forbidden_scan(url, **kwargs):
        raise AssertionError("report download must not rescan")

    monkeypatch.setattr(routes, "scan_url", forbidden_scan)
    resp = client.post(f"/report/{fmt}",
                       json={"result": sample_result()})
    assert resp.status_code == 200
    assert content_type in resp.content_type
    disposition = resp.headers.get("Content-Disposition", "")
    assert "dark-headers-report-example.com" in disposition
    assert f".{fmt}" in disposition


def test_report_post_invalid_result(client):
    resp = client.post("/report/json", json={"result": {"nope": 1}})
    assert resp.status_code == 400
    assert "error" in resp.get_json()


def test_report_get_still_works(client, monkeypatch):
    import app.routes as routes
    routes._hits.clear()
    monkeypatch.setattr(routes, "scan_url",
                        lambda url, **kwargs: sample_result())
    monkeypatch.setattr(routes, "validate_url",
                        lambda url: (True, None, url))
    resp = client.get("/report/txt?url=https://example.com")
    assert resp.status_code == 200
    assert "text/plain" in resp.content_type


# ----------------------------------------------------------------------
# Phase 07 — API validation, rate limiting, proxy trust, headers.
# ----------------------------------------------------------------------
import threading

from app.rate_limit import RateLimiter


def _mock_scan(monkeypatch):
    import app.routes as routes
    monkeypatch.setattr(
        routes, "scan_url",
        lambda url, **kwargs: {"target_url": url, "score": 100,
                                 "grade": "A+"})
    monkeypatch.setattr(routes, "validate_url",
                        lambda url: (True, None, url))
    return routes


def test_valid_scan_standard_response(client, monkeypatch):
    _mock_scan(monkeypatch)
    resp = client.post("/api/scan", json={"url": "https://example.com"})
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["success"] is True
    assert data["score"] == 100  # existing fields preserved
    assert data["request_id"]
    assert resp.headers["X-Request-ID"] == data["request_id"]
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert "default-src 'self'" in resp.headers["Content-Security-Policy"]


@pytest.mark.parametrize("kwargs,error_code", [
    ({"json": {}}, "missing_url"),
    ({"json": {"url": "   "}}, "missing_url"),
    ({"json": {"url": 123}}, "invalid_url"),
    ({"json": {"url": "https://example.com", "timeout": "x"}},
     "invalid_timeout"),
    ({"json": {"url": "https://example.com", "timeout": 0}},
     "invalid_timeout"),
    ({"json": {"url": "https://example.com", "timeout": 9999}},
     "invalid_timeout"),
    ({"data": "{not json", "content_type": "application/json"},
     "invalid_json"),
    ({"data": "url=x", "content_type": "text/plain"},
     "unsupported_media_type"),
])
def test_scan_validation_errors(client, kwargs, error_code):
    resp = client.post("/api/scan", **kwargs)
    assert resp.status_code in (400, 415)
    data = resp.get_json()
    assert data["success"] is False
    assert data["error_code"] == error_code
    assert data["error"] and data["request_id"]


def test_invalid_requests_do_not_consume_scan_capacity(client,
                                                       monkeypatch):
    routes = _mock_scan(monkeypatch)
    for _ in range(15):
        assert client.post("/api/scan", json={}).status_code == 400
    resp = client.post("/api/scan", json={"url": "https://example.com"})
    assert resp.status_code == 200


def test_oversized_body_413(client):
    resp = client.post(
        "/api/scan",
        data=b'{"url": "https://example.com", "pad": "'
        + b"x" * (1024 * 1024) + b'"}',
        content_type="application/json")
    assert resp.status_code == 413
    assert resp.get_json()["error_code"] == "payload_too_large"


def test_method_not_allowed_json(client):
    resp = client.get("/api/scan")
    assert resp.status_code == 405
    assert resp.get_json()["error_code"] == "method_not_allowed"


def test_rate_limit_429_retry_after(client, monkeypatch):
    routes = _mock_scan(monkeypatch)
    for _ in range(10):
        assert client.post(
            "/api/scan",
            json={"url": "https://example.com"}).status_code == 200
    resp = client.post("/api/scan", json={"url": "https://example.com"})
    assert resp.status_code == 429
    assert int(resp.headers["Retry-After"]) >= 1
    assert resp.get_json()["error_code"] == "rate_limited"


def test_spoofed_x_forwarded_for_ignored(client, monkeypatch):
    routes = _mock_scan(monkeypatch)
    for i in range(10):
        assert client.post(
            "/api/scan", json={"url": "https://example.com"},
            headers={"X-Forwarded-For": f"1.2.3.{i}"}).status_code == 200
    resp = client.post(
        "/api/scan", json={"url": "https://example.com"},
        headers={"X-Forwarded-For": "9.9.9.9"})
    assert resp.status_code == 429  # spoofing does not reset limit


def test_trusted_proxy_hops_honoured(monkeypatch):
    import app.routes as routes
    routes._limiter.clear()
    _mock_scan(monkeypatch)
    app = create_app({"TESTING": True, "TRUSTED_PROXY_HOPS": 1})
    proxy_client = app.test_client()
    for i in range(10):
        assert proxy_client.post(
            "/api/scan", json={"url": "https://example.com"},
            headers={"X-Forwarded-For": "1.2.3.4"}).status_code == 200
    # Different forwarded client = different bucket behind trusted proxy.
    resp = proxy_client.post(
        "/api/scan", json={"url": "https://example.com"},
        headers={"X-Forwarded-For": "5.6.7.8"})
    assert resp.status_code == 200
    resp = proxy_client.post(
        "/api/scan", json={"url": "https://example.com"},
        headers={"X-Forwarded-For": "1.2.3.4"})
    assert resp.status_code == 429


def test_rate_limiter_concurrent():
    limiter = RateLimiter()
    results = []

    def attempt():
        allowed, _retry, _remaining = limiter.check("k", 10, 60)
        results.append(allowed)

    threads = [threading.Thread(target=attempt) for _ in range(50)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert results.count(True) == 10
    assert results.count(False) == 40


def test_rate_limiter_bounded_and_expiry():
    now = [1000.0]
    limiter = RateLimiter(max_keys=5, clock=lambda: now[0])
    for i in range(20):
        limiter.check(f"key-{i}", 10, 60)
    assert limiter.tracked_keys() <= 5
    allowed, _r, _rem = limiter.check("fresh", 1, 60)
    assert allowed
    allowed, retry, _rem = limiter.check("fresh", 1, 60)
    assert not allowed and retry >= 1
    now[0] += 61  # window expires
    allowed, _r, _rem = limiter.check("fresh", 1, 60)
    assert allowed


def test_health_minimal_no_secrets(client):
    resp = client.get("/health")
    data = resp.get_json()
    assert resp.status_code == 200
    assert data["status"] == "ok"
    text = resp.get_data(as_text=True).lower()
    for forbidden in ("secret", "password", "/home/", "environ"):
        assert forbidden not in text


def test_scan_exception_no_traceback(client, monkeypatch):
    import app.routes as routes
    monkeypatch.setattr(routes, "validate_url",
                        lambda url: (True, None, url))

    def boom(url, **kwargs):
        raise RuntimeError("secret path /home/user/key.pem")

    monkeypatch.setattr(routes, "scan_url", boom)
    resp = client.post("/api/scan", json={"url": "https://example.com"})
    assert resp.status_code == 500
    body = resp.get_data(as_text=True)
    assert "Traceback" not in body
    assert "/home/user" not in body
    assert resp.get_json()["error_code"] == "internal_error"
