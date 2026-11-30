"""Tests: Flask API endpoints + rate limiting + homepage."""
import pytest

from app import create_app


@pytest.fixture()
def client():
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
    monkeypatch.setattr(routes, "scan_url", lambda url, timeout=10: {"target_url": url, "score": 100})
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
