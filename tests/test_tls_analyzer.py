"""Tests: Phase 05 TLS/HTTPS analysis with controlled local certs.

Certificates are generated locally (cryptography, test-only) and
served by local TLS servers. Verification is never disabled.
"""
import json
import socket
import ssl
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

cryptography = pytest.importorskip(
    "cryptography", reason="cryptography needed to generate test certs")
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, rsa  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

from app.scanner import scanner as scanner_module  # noqa: E402
from app.scanner.scanner import ScanError, scan_url  # noqa: E402
from app.scanner.tls_analyzer import (  # noqa: E402
    analyze_certificate,
    certificate_days_remaining,
    classify_verification_error,
    parse_certificate_der,
    tls_failure_info,
    tls_info_from_socket,
    tls_not_used_info,
)
from app.scanner.validator import ValidatedURL  # noqa: E402

NOW = datetime.now(timezone.utc)


def make_key(kind="rsa"):
    if kind == "ec":
        return ec.generate_private_key(ec.SECP256R1())
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def make_cert(subject, issuer_name, public_key, issuer_key, *,
              san=(), ip_san=(), days_before=1, days_after=365,
              is_ca=False, path_length=None):
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name(
            [x509.NameAttribute(NameOID.COMMON_NAME, subject)]))
        .issuer_name(x509.Name(
            [x509.NameAttribute(NameOID.COMMON_NAME, issuer_name)]))
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - timedelta(days=days_before))
        .not_valid_after(NOW + timedelta(days=days_after))
        .add_extension(
            x509.BasicConstraints(ca=is_ca, path_length=path_length),
            critical=True)
    )
    alt_names = [x509.DNSName(name) for name in san]
    import ipaddress
    alt_names += [x509.IPAddress(ipaddress.ip_address(ip)) for ip in ip_san]
    if alt_names:
        builder = builder.add_extension(
            x509.SubjectAlternativeName(alt_names), critical=False)
    return builder.sign(issuer_key, hashes.SHA256())


def pem_cert(cert):
    return cert.public_bytes(serialization.Encoding.PEM)


def pem_key(key):
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption())


@pytest.fixture(scope="module")
def ca():
    key = make_key()
    cert = make_cert("Test Root CA", "Test Root CA", key.public_key(),
                     key, is_ca=True)
    return cert, key


def leaf(ca, san=("localhost",), kind="rsa", **kwargs):
    ca_cert, ca_key = ca
    key = make_key(kind)
    cert = make_cert("localhost", "Test Root CA", key.public_key(),
                     ca_key, san=san, **kwargs)
    return cert, key


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@contextmanager
def tls_server(tmp_path, cert, key, chain_pem=b"", host="127.0.0.1",
               min_version=None, max_version=None, sni_seen=None):
    cert_file = tmp_path / "cert.pem"
    key_file = tmp_path / "key.pem"
    cert_file.write_bytes(pem_cert(cert) + chain_pem)
    key_file.write_bytes(pem_key(key))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    if min_version is not None:
        context.minimum_version = min_version
    if max_version is not None:
        context.maximum_version = max_version
    context.load_cert_chain(str(cert_file), str(key_file))
    if sni_seen is not None:
        def _sni(sock, hostname, ctx):
            sni_seen.append(hostname)
        context.sni_callback = _sni
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    class Server(ThreadingHTTPServer):
        address_family = family
    try:
        server = Server((host, 0), _Handler)
    except OSError as exc:
        pytest.skip(f"cannot bind {host}: {exc}")
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()


def connect(port, ca_cert, hostname="localhost", ip="127.0.0.1",
            timeout=5):
    """Verified connection to a pinned IP with SNI hostname."""
    context = ssl.create_default_context(cadata=pem_cert(ca_cert).decode())
    raw = socket.create_connection((ip, port), timeout=timeout)
    return context.wrap_socket(raw, server_hostname=hostname)


# 1/11/15/16. Valid cert, metadata, SNI, hostname verification
def test_valid_certificate_metadata_and_sni(ca, tmp_path):
    cert, key = leaf(ca)
    sni_seen = []
    with tls_server(tmp_path, cert, key, sni_seen=sni_seen) as port:
        with connect(port, ca[0]) as sock:
            info = tls_info_from_socket(sock, "localhost")
    assert sni_seen == ["localhost"]
    assert info["available"] is True
    assert info["negotiated_version"] in ("TLS 1.2", "TLS 1.3")
    assert info["cipher_suite"]["name"]
    certificate = info["certificate"]
    assert "commonName=localhost" in certificate["subject"]
    assert "commonName=Test Root CA" in certificate["issuer"]
    assert certificate["san"] == ["localhost"]
    assert certificate["hostname_match"] is True
    assert certificate["chain_verified"] is True
    assert certificate["days_remaining"] > 300
    assert certificate["serial_number"]
    assert certificate["signature_algorithm"] == "sha256WithRSAEncryption"
    assert certificate["public_key_type"] == "RSA"
    assert certificate["public_key_size"] == 2048
    assert info["findings"][0]["finding_id"] == "tls-certificate-valid"
    assert info["findings"][0]["severity"] == "info"
    json.dumps(info)


def test_ec_certificate_metadata(ca, tmp_path):
    cert, key = leaf(ca, kind="ec")
    with tls_server(tmp_path, cert, key) as port:
        with connect(port, ca[0]) as sock:
            info = tls_info_from_socket(sock, "localhost")
    assert info["certificate"]["public_key_type"] == "EC"
    assert info["certificate"]["public_key_curve"] == "prime256v1"
    assert info["certificate"]["public_key_size"] == 256


# 2/3. Expired / not-yet-valid
@pytest.mark.parametrize("kwargs,finding_id", [
    ({"days_before": 10, "days_after": -1}, "tls-certificate-expired"),
    ({"days_before": -2, "days_after": 365},
     "tls-certificate-not-yet-valid"),
])
def test_invalid_validity_period(ca, tmp_path, kwargs, finding_id):
    cert, key = leaf(ca, **kwargs)
    with tls_server(tmp_path, cert, key) as port:
        with pytest.raises(ssl.SSLCertVerificationError) as excinfo:
            connect(port, ca[0])
    info = tls_failure_info("localhost", str(excinfo.value))
    assert info["available"] is False
    assert info["certificate"] is None  # never fetched unverified
    assert info["findings"][0]["finding_id"] == finding_id
    assert info["findings"][0]["severity"] == "high"


# 4/5. Hostname mismatch / wildcard matching (real verification)
def test_hostname_mismatch(ca, tmp_path):
    cert, key = leaf(ca, san=("other.example",))
    with tls_server(tmp_path, cert, key) as port:
        with pytest.raises(ssl.SSLCertVerificationError) as excinfo:
            connect(port, ca[0], hostname="localhost")
    info = tls_failure_info("localhost", str(excinfo.value))
    assert info["findings"][0]["finding_id"] == "tls-hostname-mismatch"


def test_wildcard_san_matching(ca, tmp_path):
    cert, key = leaf(ca, san=("*.example.com",))
    with tls_server(tmp_path, cert, key) as port:
        with connect(port, ca[0], hostname="a.example.com") as sock:
            info = tls_info_from_socket(sock, "a.example.com")
        assert info["certificate"]["hostname_match"] is True
        # Wildcard covers one label only.
        with pytest.raises(ssl.SSLCertVerificationError):
            connect(port, ca[0], hostname="a.b.example.com")
        with pytest.raises(ssl.SSLCertVerificationError):
            connect(port, ca[0], hostname="example.com")


# 6. Untrusted / self-signed
def test_self_signed_rejected_by_other_ca(ca, tmp_path):
    key = make_key()
    cert = make_cert("localhost", "localhost", key.public_key(), key,
                     san=("localhost",))
    with tls_server(tmp_path, cert, key) as port:
        with pytest.raises(ssl.SSLCertVerificationError) as excinfo:
            connect(port, ca[0])
    info = tls_failure_info("localhost", str(excinfo.value))
    assert info["findings"][0]["severity"] == "high"
    assert info["findings"][0]["finding_id"] in (
        "tls-untrusted-certificate", "tls-incomplete-chain",
        "tls-verification-failed")


# 7. Missing intermediate
def test_missing_intermediate(ca, tmp_path):
    root_cert, root_key = ca
    intermediate_key = make_key()
    intermediate = make_cert(
        "Test Intermediate", "Test Root CA",
        intermediate_key.public_key(), root_key, is_ca=True,
        path_length=0)
    leaf_key = make_key()
    leaf_cert = make_cert(
        "localhost", "Test Intermediate", leaf_key.public_key(),
        intermediate_key, san=("localhost",))
    # Server presents leaf only: chain cannot be built.
    with tls_server(tmp_path, leaf_cert, leaf_key) as port:
        with pytest.raises(ssl.SSLCertVerificationError) as excinfo:
            connect(port, root_cert)
    info = tls_failure_info("localhost", str(excinfo.value))
    assert info["findings"][0]["finding_id"] == "tls-incomplete-chain"
    # With the intermediate served, verification succeeds.
    with tls_server(tmp_path, leaf_cert, leaf_key,
                    chain_pem=pem_cert(intermediate)) as port:
        with connect(port, root_cert) as sock:
            info = tls_info_from_socket(sock, "localhost")
    assert info["certificate"]["chain_verified"] is True


# 8/9/10. Negotiated versions
@pytest.mark.parametrize("version,expected", [
    (ssl.TLSVersion.TLSv1_2, "TLS 1.2"),
    (ssl.TLSVersion.TLSv1_3, "TLS 1.3"),
])
def test_negotiated_tls_version(ca, tmp_path, version, expected):
    cert, key = leaf(ca)
    try:
        with tls_server(tmp_path, cert, key, min_version=version,
                        max_version=version) as port:
            with connect(port, ca[0]) as sock:
                info = tls_info_from_socket(sock, "localhost")
    except (ssl.SSLError, OSError) as exc:
        pytest.skip(f"{expected} not supported here: {exc}")
    assert info["negotiated_version"] == expected


def test_obsolete_version_classified():
    class FakeSocket:
        def version(self):
            return "TLSv1.1"

        def cipher(self):
            return ("ECDHE-RSA-AES128-SHA", "TLSv1.1", 128)

        def getpeercert(self, binary_form=False):
            return None if binary_form else {}

    info = tls_info_from_socket(FakeSocket(), "example.com")
    assert info["negotiated_version"] == "TLS 1.1"
    assert info["findings"][0]["finding_id"] == "tls-obsolete-version"
    assert info["findings"][0]["severity"] == "high"


# 12. Expiry calculations / near expiry
def test_expiry_calculation():
    now = datetime(2027, 1, 1, tzinfo=timezone.utc)
    assert certificate_days_remaining(
        now + timedelta(days=10), now) == 10
    assert certificate_days_remaining(
        now - timedelta(days=2), now) == -2
    assert certificate_days_remaining(None, now) is None


def test_near_expiry_finding():
    cert = {
        "subject": ((("commonName", "localhost"),),),
        "issuer": ((("commonName", "CA"),),),
        "subjectAltName": (("DNS", "localhost"),),
        "notBefore": "Jan  1 00:00:00 2026 GMT",
        "notAfter": "Jan 20 00:00:00 2027 GMT",
        "serialNumber": "01", "version": 3,
    }
    now = datetime(2027, 1, 10, tzinfo=timezone.utc)
    certificate, findings = analyze_certificate(
        cert, None, "localhost", now=now)
    assert certificate["days_remaining"] == 10
    assert findings[0]["finding_id"] == "tls-certificate-near-expiry"
    assert findings[0]["severity"] == "low"


# 13/14. IPv4 / IPv6
def test_ipv6_connection(ca, tmp_path):
    cert, key = leaf(ca, san=("localhost",), ip_san=("::1",))
    with tls_server(tmp_path, cert, key, host="::1") as port:
        with connect(port, ca[0], ip="::1") as sock:
            info = tls_info_from_socket(sock, "localhost")
    assert info["available"] is True


# 17/18/19/22/23. Scanner integration: pinning, deadline, cleanup,
# JSON, backward compatibility
def _patch_local_https(monkeypatch, port, ca_cert):
    def fake_validate(url, deadline=None, **kwargs):
        return ValidatedURL(
            url=f"https://localhost:{port}/", scheme="https",
            hostname="localhost", port=port, explicit_port=True,
            ips=("127.0.0.1",), is_ip_literal=False)

    monkeypatch.setattr(
        scanner_module, "_validate_hop_detailed", fake_validate)
    real_create = ssl.create_default_context
    monkeypatch.setattr(
        scanner_module.ssl, "create_default_context",
        lambda *a, **k: real_create(
            cadata=pem_cert(ca_cert).decode()))


def test_scanner_result_has_tls_section(ca, tmp_path, monkeypatch):
    cert, key = leaf(ca)
    with tls_server(tmp_path, cert, key) as port:
        _patch_local_https(monkeypatch, port, ca[0])
        result = scan_url(f"https://localhost:{port}/", timeout=10)
    assert result["tls"]["available"] is True
    assert result["tls"]["certificate"]["hostname_match"] is True
    assert result["tls"]["redirect_security"]["final_scheme"] == "https"
    # Existing fields preserved.
    for field in ("target_url", "final_url", "score", "grade",
                  "findings", "breakdown", "score_explanation"):
        assert field in result
    json.dumps(result)


def test_scanner_expired_cert_error_carries_tls(ca, tmp_path,
                                                monkeypatch):
    cert, key = leaf(ca, days_before=10, days_after=-1)
    with tls_server(tmp_path, cert, key) as port:
        _patch_local_https(monkeypatch, port, ca[0])
        with pytest.raises(ScanError) as excinfo:
            scan_url(f"https://localhost:{port}/", timeout=10)
    assert excinfo.value.code == "tls_verification_failed"
    assert excinfo.value.tls["findings"][0]["finding_id"] == \
        "tls-certificate-expired"


def test_http_result_tls_not_used():
    info = tls_not_used_info("http", https_tested=False)
    assert info["available"] is False
    assert info["tested"] is False
    assert info["certificate"] is None
    assert info["findings"][0]["finding_id"] == "https-not-used"
    json.dumps(info)


# 20/21. Malformed certificate / inspection failure handling
def test_malformed_der():
    with pytest.raises(ValueError):
        parse_certificate_der(b"\x30\x03\x02\x01")
    assert parse_certificate_der(b"")["public_key_type"] is None
    certificate, _findings = analyze_certificate(
        {}, b"not-a-certificate", "localhost")
    assert certificate["signature_algorithm"] is None


def test_classify_verification_messages():
    cases = {
        "certificate has expired": "tls-certificate-expired",
        "certificate is not yet valid": "tls-certificate-not-yet-valid",
        "Hostname mismatch, certificate is not valid for 'x'":
            "tls-hostname-mismatch",
        "unable to get local issuer certificate":
            "tls-incomplete-chain",
        "self-signed certificate": "tls-untrusted-certificate",
        "something else": "tls-verification-failed",
    }
    for message, expected in cases.items():
        assert classify_verification_error(message)[0] == expected


def test_no_cert_none_anywhere():
    import pathlib
    for path in pathlib.Path("app").rglob("*.py"):
        assert "verify_mode = ssl.CERT_NONE" not in path.read_text(), path
        assert "verify_mode=ssl.CERT_NONE" not in path.read_text(), path
