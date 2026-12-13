"""Phase 01 tests: URL validator + SSRF / DNS-rebinding hardening.

All DNS is mocked and all connections are faked or local — no external
targets are contacted.
"""
import socket
import ssl
import time

import pytest

import app.scanner.scanner as scanner_mod
import app.scanner.validator as validator_mod
from app.scanner import ScanError, scan_url
from app.scanner.validator import (
    _ip_is_blocked,
    resolve_and_validate,
    validate_url,
    validate_url_detailed,
)

PUBLIC_IP = "93.184.216.34"
PUBLIC_IP2 = "93.184.216.35"


def fake_dns(monkeypatch, mapping):
    """Install a mocked getaddrinfo from {host: [ips]}. Returns call log."""
    calls = []

    def _getaddrinfo(host, port=None, *args, **kwargs):
        calls.append(host)
        ips = mapping.get(host)
        if ips is None:
            raise socket.gaierror(f"unknown host {host}")
        if callable(ips):
            ips = ips()
        result = []
        for ip in ips:
            family = socket.AF_INET6 if ":" in ip else socket.AF_INET
            result.append((family, socket.SOCK_STREAM, 6, "", (ip, port or 0)))
        return result

    monkeypatch.setattr(socket, "getaddrinfo", _getaddrinfo)
    return calls


# ---------------------------------------------------------------- policy

@pytest.mark.parametrize("ip", [
    "127.0.0.1", "127.5.0.1", "::1",                      # loopback
    "10.0.0.5", "172.16.0.1", "172.31.255.1", "192.168.1.1",  # RFC1918
    "fd00::1", "fc12:3456::1",                            # IPv6 ULA
    "169.254.1.1", "fe80::1",                             # link-local
    "224.0.0.1", "ff02::1",                               # multicast
    "240.0.0.1", "255.255.255.255",                       # reserved/broadcast
    "0.0.0.0", "::",                                      # unspecified
    "100.64.0.1", "100.100.100.200", "100.127.255.254",   # CGNAT 100.64/10
    "169.254.169.254", "169.254.170.2", "fd00:ec2::254",  # cloud metadata
    "::ffff:127.0.0.1", "::ffff:10.0.0.1",                # IPv4-mapped unsafe
    "::ffff:169.254.169.254", "::ffff:100.64.0.1",
    "198.18.0.1", "192.0.2.1", "2001:db8::1",             # benchmarking/docs
    "64:ff9b::a9fe:a9fe",                                 # NAT64-embedded metadata
])
def test_blocked_ip_policy(ip):
    assert _ip_is_blocked(ip), f"{ip} must be blocked"


@pytest.mark.parametrize("ip", [PUBLIC_IP, "8.8.8.8", "1.1.1.1",
                                "2606:2800:220:1:248:1893:25c8:1946"])
def test_public_ip_policy(ip):
    assert not _ip_is_blocked(ip), f"{ip} must be allowed"


@pytest.mark.parametrize("url", [
    "http://100.64.0.1/",
    "http://100.127.255.254/admin",
    "http://[::ffff:127.0.0.1]/",
    "http://[fd00:ec2::254]/latest/meta-data/",
    "http://169.254.170.2/",
])
def test_blocked_literal_urls(url):
    ok, err, _ = validate_url(url)
    assert not ok and err


def test_public_literal_url_ok():
    ok, err, validated = validate_url_detailed(f"https://{PUBLIC_IP}/path")
    assert ok, err
    assert validated.ips == (PUBLIC_IP,)
    assert validated.is_ip_literal


# ---------------------------------------------------------------- DNS

def test_mixed_public_private_dns_rejected(monkeypatch):
    fake_dns(monkeypatch, {"mixed.example.com": [PUBLIC_IP, "10.0.0.9"]})
    ok, err, _ = validate_url("https://mixed.example.com/")
    assert not ok and "blocked" in err


def test_mixed_public_cgnat_dns_rejected(monkeypatch):
    fake_dns(monkeypatch, {"mixed.example.com": [PUBLIC_IP, "100.64.0.7"]})
    ok, err, _ = validate_url("https://mixed.example.com/")
    assert not ok and "blocked" in err


def test_all_public_dns_ok_with_pinned_ips(monkeypatch):
    fake_dns(monkeypatch, {"example.com": [PUBLIC_IP, PUBLIC_IP2]})
    ok, err, validated = validate_url_detailed("https://example.com/")
    assert ok, err
    assert set(validated.ips) == {PUBLIC_IP, PUBLIC_IP2}
    assert validated.hostname == "example.com"
    assert validated.port == 443


def test_dns_error_is_safe(monkeypatch):
    fake_dns(monkeypatch, {})
    ok, err, ips = resolve_and_validate("nope.example.com")
    assert not ok and ips == [] and "resolve" in err


def test_dns_timeout_bounded(monkeypatch):
    def slow(host, port=None, *a, **k):
        time.sleep(0.4)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (PUBLIC_IP, 0))]

    monkeypatch.setattr(socket, "getaddrinfo", slow)
    monkeypatch.setattr(validator_mod, "DNS_TIMEOUT_SECONDS", 0.05)
    started = time.monotonic()
    ok, err, _ = resolve_and_validate("slow.example.com")
    assert not ok and "timed out" in err
    assert time.monotonic() - started < 0.35


# ---------------------------------------------------------------- parsing

@pytest.mark.parametrize("bad", [
    r"https://example.com\@127.0.0.1/",        # backslash ambiguity
    r"https://example.com\path",
    "https://exa mple.com/",                   # internal whitespace
    "https://example.com/\tpath",
    "https://example.com/\x01path",            # control character
    "http://@example.com/",                    # empty userinfo
    "http://:pass@example.com/",               # empty username
    "http://user:pass@example.com/",           # embedded credentials
    "https://example.com:99999/",              # invalid port
    "https://example.com:0/",
    "https://example.com:abc/",
    "http://[fe80::1%25eth0]/",                # IPv6 zone identifier
    "https://bad_host.example.com/",           # underscore hostname
    "http://2130706433/",                      # integer IP form
    "http://0x7f000001/",                      # hex IP form
    "http://127.1/",                           # short dotted form
    "http://0177.0.0.1/",                      # octal part
    "http://0x7f.0.0.1/",                      # hex part
    "javascript:alert(1)",
    "data:text/html;base64,SGVsbG8=",
    "https:example.com",                       # scheme without //
    "https://example..com/",                   # empty label
    "https://-bad.example.com/",               # leading hyphen label
    "https://" + "a" * 64 + ".example.com/",   # label too long
    "ftp://example.com/",
])
def test_malformed_or_ambiguous_urls_blocked(bad):
    ok, err, _ = validate_url(bad)
    assert not ok, f"{bad!r} should be blocked"
    assert err


def test_scheme_relative_url_normalized(monkeypatch):
    fake_dns(monkeypatch, {"example.com": [PUBLIC_IP]})
    ok, err, norm = validate_url("//example.com/path?q=1")
    assert ok, err
    assert norm == "https://example.com/path?q=1"


def test_unicode_hostname_idna_normalized(monkeypatch):
    calls = fake_dns(monkeypatch, {"xn--mnchen-3ya.de": [PUBLIC_IP]})
    ok, err, validated = validate_url_detailed("https://münchen.de/path")
    assert ok, err
    assert validated.hostname == "xn--mnchen-3ya.de"
    assert validated.url == "https://xn--mnchen-3ya.de/path"
    assert calls == ["xn--mnchen-3ya.de"]  # DNS asked for punycode only


def test_bare_host_with_port(monkeypatch):
    fake_dns(monkeypatch, {"example.com": [PUBLIC_IP]})
    ok, err, validated = validate_url_detailed("example.com:8080/path")
    assert ok, err
    assert validated.url == "https://example.com:8080/path"
    assert validated.port == 8080 and validated.explicit_port
    assert validated.host_header == "example.com:8080"


def test_non_string_url_rejected():
    for bad in (123, ["https://example.com"], {"url": "x"}, None):
        ok, err, _ = validate_url(bad)
        assert not ok and err


# ------------------------------------------------- connection pinning

class FakeSocket:
    def __init__(self):
        self.closed = False

    def settimeout(self, _t):
        pass

    def close(self):
        self.closed = True


class FakeResponse:
    def __init__(self, status=200, headers=None):
        self.status = status
        self._headers = headers or [("Content-Type", "text/html")]

    def getheaders(self):
        return list(self._headers)


def install_fake_http(monkeypatch, responses):
    """Fake create_connection + HTTPConnection. Returns (connects, conns)."""
    connects = []
    conns = []
    queue = list(responses)

    def fake_create_connection(address, timeout=None):
        connects.append(address)
        return FakeSocket()

    class FakeConn:
        def __init__(self, host, port, timeout=None):
            self.host = host
            self.port = port
            self.sock = None
            self.headers_sent = {}
            self.request_line = None
            conns.append(self)

        def putrequest(self, method, target, **kwargs):
            self.request_line = (method, target)

        def putheader(self, name, value):
            self.headers_sent[name] = value

        def endheaders(self):
            pass

        def getresponse(self):
            return queue.pop(0)

        def close(self):
            pass

    monkeypatch.setattr(socket, "create_connection", fake_create_connection)
    monkeypatch.setattr(scanner_mod.http.client, "HTTPConnection", FakeConn)
    return connects, conns


def test_dns_rebinding_cannot_change_destination(monkeypatch):
    """DNS answers public at validation, private afterwards.

    The connection must go to the validated public IP, DNS must be
    asked exactly once, and the Host header keeps the hostname.
    """
    answers = [[PUBLIC_IP], ["127.0.0.1"], ["127.0.0.1"]]
    calls = fake_dns(monkeypatch, {"rebind.example.com": lambda: answers.pop(0)})
    connects, conns = install_fake_http(monkeypatch, [FakeResponse(200)])

    result = scan_url("http://rebind.example.com/")
    assert result["status_code"] == 200
    assert calls == ["rebind.example.com"]          # resolved exactly once
    assert connects == [(PUBLIC_IP, 80)]            # pinned validated IP
    assert conns[0].headers_sent["Host"] == "rebind.example.com"


@pytest.mark.parametrize("location", [
    "http://127.0.0.1/admin",
    "http://169.254.169.254/latest/meta-data/",
    "http://100.64.0.1/internal",
    "http://[::1]/admin",
])
def test_redirect_to_blocked_destination_refused(monkeypatch, location):
    fake_dns(monkeypatch, {"example.com": [PUBLIC_IP]})
    connects, _conns = install_fake_http(monkeypatch, [
        FakeResponse(302, [("Location", location)]),
    ])
    with pytest.raises(ScanError):
        scan_url("http://example.com/")
    # Only the first (validated) destination was ever connected to.
    assert connects == [(PUBLIC_IP, 80)]


def test_redirect_revalidates_and_repins(monkeypatch):
    fake_dns(monkeypatch, {
        "example.com": [PUBLIC_IP],
        "other.example.com": [PUBLIC_IP2],
    })
    connects, conns = install_fake_http(monkeypatch, [
        FakeResponse(301, [("Location", "https://other.example.com/final")]),
        FakeResponse(200),
    ])

    class FakeContext:
        check_hostname = False
        verify_mode = None

        def wrap_socket(self, sock, server_hostname=None):
            self.server_hostname = server_hostname
            return sock

    ctx = FakeContext()
    monkeypatch.setattr(ssl, "create_default_context", lambda: ctx)

    result = scan_url("http://example.com/")
    assert result["final_url"] == "https://other.example.com/final"
    assert result["redirect_count"] == 1
    assert connects == [(PUBLIC_IP, 80), (PUBLIC_IP2, 443)]
    assert ctx.server_hostname == "other.example.com"


def test_https_sni_and_cert_verification_preserved(monkeypatch):
    fake_dns(monkeypatch, {"example.com": [PUBLIC_IP]})
    connects, conns = install_fake_http(monkeypatch, [FakeResponse(200)])
    seen = {}

    class FakeContext:
        check_hostname = False
        verify_mode = None

        def wrap_socket(self, sock, server_hostname=None):
            seen["server_hostname"] = server_hostname
            seen["check_hostname"] = self.check_hostname
            seen["verify_mode"] = self.verify_mode
            return sock

    monkeypatch.setattr(ssl, "create_default_context", lambda: FakeContext())
    result = scan_url("https://example.com/")
    assert result["is_https"] is True
    assert connects == [(PUBLIC_IP, 443)]            # pinned IP
    assert seen["server_hostname"] == "example.com"  # SNI = hostname
    assert seen["check_hostname"] is True
    assert seen["verify_mode"] == ssl.CERT_REQUIRED
    assert conns[0].headers_sent["Host"] == "example.com"


def test_https_cert_failure_no_fallback(monkeypatch):
    fake_dns(monkeypatch, {"example.com": [PUBLIC_IP, PUBLIC_IP2]})
    connects, _conns = install_fake_http(monkeypatch, [FakeResponse(200)])

    class BadContext:
        check_hostname = False
        verify_mode = None

        def wrap_socket(self, sock, server_hostname=None):
            raise ssl.SSLCertVerificationError("certificate verify failed")

    monkeypatch.setattr(ssl, "create_default_context", lambda: BadContext())
    with pytest.raises(ScanError, match="TLS certificate verification failed"):
        scan_url("https://example.com/")
    assert len(connects) == 1  # no retry on second IP, no plaintext fallback


def test_safe_get_refuses_unvalidated_string():
    with pytest.raises(ScanError):
        scanner_mod._safe_get("http://example.com/", timeout=5)
