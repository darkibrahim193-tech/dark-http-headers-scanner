"""Tests: URL validation + SSRF / DNS rebinding protection."""
import socket

import pytest

from app.scanner.validator import resolve_and_validate, validate_url


@pytest.fixture(autouse=True)
def _public_dns(monkeypatch):
    """The sandbox DNS returns a 198.18.x (benchmarking, flagged private)
    address for example.com. Pin it to its real public IP for these tests."""
    orig = socket.getaddrinfo

    def fake(host, *a, **k):
        if host == "example.com":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]
        return orig(host, *a, **k)

    monkeypatch.setattr(socket, "getaddrinfo", fake)


@pytest.mark.parametrize("bad", [
    "",
    "   ",
    "ftp://example.com",
    "file:///etc/passwd",
    "javascript:alert(1)",
    "gopher://example.com",
    "http://",
    "http://127.0.0.1",
    "http://127.0.0.1:8080/admin",
    "http://localhost",
    "http://localhost:5000",
    "http://10.0.0.5",
    "http://172.16.0.1",
    "http://192.168.1.1",
    "http://169.254.169.254/latest/meta-data/",   # cloud metadata
    "http://[::1]/",
    "http://0.0.0.0/",
    "http://user:pass@example.com@127.0.0.1/",
    "http://metadata.google.internal/",
    "x" * 3000,
])
def test_blocked_urls(bad):
    ok, err, _ = validate_url(bad)
    assert not ok, f"{bad!r} should be blocked, got ok"
    assert err


def test_valid_url_gets_scheme():
    ok, err, norm = validate_url("example.com")
    assert ok, err
    assert norm.startswith("https://")


def test_valid_https_url():
    ok, err, norm = validate_url("https://example.com/path?q=1")
    assert ok, err
    assert norm == "https://example.com/path?q=1"


def test_localhost_resolution_blocked():
    ok, err, ips = resolve_and_validate("localhost")
    assert not ok
    assert "127.0.0.1" in err or "blocked" in err.lower()


def test_metadata_ip_blocked():
    ok, err, _ = resolve_and_validate("169.254.169.254")
    assert not ok
