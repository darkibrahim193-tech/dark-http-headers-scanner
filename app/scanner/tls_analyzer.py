"""TLS/HTTPS inspection (Phase 05).

DARK HTTP SECURITY HEADERS SCANNER v4.0.4 — DARK IBRAHIM

Design
------
TLS information is captured from the SAME verified connection the
scanner already makes to the Phase 01 validated/pinned IP, with the
original hostname used for SNI and certificate hostname verification.
No second handshake, no independent DNS resolution, and never
CERT_NONE: an invalid certificate fails the handshake exactly as
before, and the failure is classified from OpenSSL's verification
message. Because verification is never disabled, certificate details
are only reported for certificates that actually verified; for a
failed verification we report the failure class, not invented
certificate contents.

Only the Python standard library is used. ``getpeercert()`` provides
subject/issuer/SAN/dates/serial; a small read-only DER parser
extracts the signature algorithm and public-key type/size from the
peer's public certificate (public material only — no private keys).

Revocation (OCSP/CRL) is NOT checked and never claimed. Only the
negotiated protocol/cipher are reported; supported-version
enumeration is not performed and not claimed. A valid certificate
does not by itself prove a website is secure.
"""

import re
from datetime import datetime, timezone

NEAR_EXPIRY_DAYS = 30
OBSOLETE_VERSIONS = {"TLSv1": "TLS 1.0", "TLSv1.1": "TLS 1.1",
                     "SSLv2": "SSL 2.0", "SSLv3": "SSL 3.0"}
_VERSION_NAMES = {"TLSv1.3": "TLS 1.3", "TLSv1.2": "TLS 1.2",
                  **OBSOLETE_VERSIONS}

_SIGNATURE_ALGORITHMS = {
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
}
_KEY_ALGORITHMS = {
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.10045.2.1": "EC",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    "1.2.840.10040.4.1": "DSA",
}
_EC_CURVES = {
    "1.2.840.10045.3.1.7": ("prime256v1", 256),
    "1.3.132.0.34": ("secp384r1", 384),
    "1.3.132.0.35": ("secp521r1", 521),
    "1.3.132.0.10": ("secp256k1", 256),
}


def _finding(finding_id, title, description, severity, evidence,
             remediation, confidence="high", category="tls"):
    return {
        "finding_id": finding_id,
        "title": title,
        "description": description,
        "severity": severity,
        "evidence": evidence,
        "remediation": remediation,
        "confidence": confidence,
        "category": category,
    }


# ---------------------------------------------------------- DER parsing

def _read_tlv(data, offset):
    """Read one DER TLV. Returns (tag, content_start, content_end, next)."""
    if offset >= len(data):
        raise ValueError("truncated DER")
    tag = data[offset]
    offset += 1
    if tag & 0x1F == 0x1F:  # multi-byte tag
        while offset < len(data) and data[offset] & 0x80:
            offset += 1
        offset += 1
    if offset >= len(data):
        raise ValueError("truncated DER length")
    first = data[offset]
    offset += 1
    if first & 0x80:
        count = first & 0x7F
        if count == 0 or count > 4 or offset + count > len(data):
            raise ValueError("invalid DER length")
        length = int.from_bytes(data[offset:offset + count], "big")
        offset += count
    else:
        length = first
    end = offset + length
    if end > len(data):
        raise ValueError("truncated DER content")
    return tag, offset, end, end


def _children(data, start, end):
    items = []
    offset = start
    while offset < end:
        tag, content_start, content_end, nxt = _read_tlv(data, offset)
        items.append((tag, content_start, content_end))
        offset = nxt
    return items


def _decode_oid(data, start, end):
    if start >= end:
        raise ValueError("empty OID")
    first = data[start]
    parts = [first // 40, first % 40]
    value = 0
    for byte in data[start + 1:end]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(value)
            value = 0
    return ".".join(str(p) for p in parts)


def parse_certificate_der(der):
    """Extract signature/key metadata from a public certificate (DER).

    Returns a dict; fields that cannot be determined are None.
    Raises ValueError on malformed input.
    """
    result = {
        "signature_algorithm": None,
        "signature_algorithm_oid": None,
        "public_key_type": None,
        "public_key_size": None,
        "public_key_curve": None,
    }
    if not der:
        return result
    tag, start, end, _ = _read_tlv(der, 0)
    if tag != 0x30:
        raise ValueError("certificate is not a SEQUENCE")
    top = _children(der, start, end)
    if len(top) < 3:
        raise ValueError("certificate has too few elements")
    # Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm,
    #                            signatureValue }
    _tag, sig_start, sig_end = top[1]
    sig_children = _children(der, sig_start, sig_end)
    if sig_children and sig_children[0][0] == 0x06:
        oid = _decode_oid(der, sig_children[0][1], sig_children[0][2])
        result["signature_algorithm_oid"] = oid
        result["signature_algorithm"] = _SIGNATURE_ALGORITHMS.get(oid, oid)

    _tag, tbs_start, tbs_end = top[0]
    tbs = _children(der, tbs_start, tbs_end)
    index = 0
    if tbs and tbs[0][0] == 0xA0:  # [0] version
        index = 1
    # serial, signature, issuer, validity, subject, subjectPublicKeyInfo
    spki_index = index + 5
    if spki_index >= len(tbs):
        return result
    _tag, spki_start, spki_end = tbs[spki_index]
    spki = _children(der, spki_start, spki_end)
    if len(spki) < 2:
        return result
    _tag, alg_start, alg_end = spki[0]
    alg_children = _children(der, alg_start, alg_end)
    if not alg_children or alg_children[0][0] != 0x06:
        return result
    key_oid = _decode_oid(der, alg_children[0][1], alg_children[0][2])
    key_type = _KEY_ALGORITHMS.get(key_oid, key_oid)
    result["public_key_type"] = key_type
    # BIT STRING: first content byte is the unused-bits count.
    _tag, bits_start, bits_end = spki[1]
    if bits_start >= bits_end:
        return result
    key_bytes = der[bits_start + 1:bits_end]
    if key_type == "RSA" and key_bytes:
        try:
            _t, seq_start, seq_end, _n = _read_tlv(key_bytes, 0)
            ints = _children(key_bytes, seq_start, seq_end)
            if ints:
                modulus = key_bytes[ints[0][1]:ints[0][2]].lstrip(b"\x00")
                result["public_key_size"] = len(modulus) * 8
        except ValueError:
            pass
    elif key_type == "EC" and len(alg_children) > 1 \
            and alg_children[1][0] == 0x06:
        curve_oid = _decode_oid(der, alg_children[1][1], alg_children[1][2])
        curve, size = _EC_CURVES.get(curve_oid, (curve_oid, None))
        result["public_key_curve"] = curve
        result["public_key_size"] = size
    elif key_type in ("Ed25519", "Ed448"):
        result["public_key_size"] = len(key_bytes) * 8
    return result


# ---------------------------------------------------------- certificate

def _name_to_string(name_tuple):
    parts = []
    for rdn in name_tuple or ():
        for key, value in rdn:
            parts.append(f"{key}={value}")
    return ", ".join(parts) or None


def _parse_cert_time(value):
    """Parse OpenSSL cert time ('Jun  1 12:00:00 2027 GMT') to UTC."""
    if not value:
        return None
    normalized = re.sub(r"\s+", " ", value.strip())
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y"):
        try:
            parsed = datetime.strptime(normalized, fmt)
            return parsed.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def certificate_days_remaining(not_after, now=None):
    """Whole days until expiry (negative when expired), or None."""
    if not_after is None:
        return None
    now = now or datetime.now(timezone.utc)
    return (not_after - now).days


def analyze_certificate(cert, der, hostname, now=None):
    """Build the certificate section + findings for a VERIFIED cert.

    Only called after a successful verified handshake, so
    hostname_match and chain_verified are True by construction —
    they are reported as observed facts, not re-derived with custom
    matching logic.
    """
    now = now or datetime.now(timezone.utc)
    not_before = _parse_cert_time(cert.get("notBefore"))
    not_after = _parse_cert_time(cert.get("notAfter"))
    days = certificate_days_remaining(not_after, now)
    san = [value for kind, value in cert.get("subjectAltName", ())
           if kind == "DNS"]
    ip_san = [value for kind, value in cert.get("subjectAltName", ())
              if kind == "IP Address"]
    try:
        der_info = parse_certificate_der(der)
    except (ValueError, IndexError):
        der_info = {
            "signature_algorithm": None, "signature_algorithm_oid": None,
            "public_key_type": None, "public_key_size": None,
            "public_key_curve": None,
        }
    certificate = {
        "subject": _name_to_string(cert.get("subject")),
        "issuer": _name_to_string(cert.get("issuer")),
        "san": san,
        "ip_san": ip_san,
        "not_before": not_before.isoformat() if not_before else None,
        "not_after": not_after.isoformat() if not_after else None,
        "days_remaining": days,
        "serial_number": cert.get("serialNumber"),
        "version": cert.get("version"),
        "hostname_match": True,
        "chain_verified": True,
        **der_info,
    }
    findings = []
    if not_after is not None and not_after < now:
        findings.append(_finding(
            "tls-certificate-expired", "Certificate expired",
            "The presented certificate is past its expiry date.",
            "high", f"notAfter={certificate['not_after']}",
            "Renew the certificate and automate renewal."))
    elif days is not None and days <= NEAR_EXPIRY_DAYS:
        findings.append(_finding(
            "tls-certificate-near-expiry",
            "Certificate nearing expiration",
            f"The certificate expires in {days} day(s).",
            "medium" if days <= 7 else "low",
            f"notAfter={certificate['not_after']}",
            "Renew the certificate before it expires; automate "
            "renewal where possible."))
    if not_before is not None and not_before > now:
        findings.append(_finding(
            "tls-certificate-not-yet-valid",
            "Certificate not yet valid",
            "The certificate validity period has not started.",
            "high", f"notBefore={certificate['not_before']}",
            "Install a currently valid certificate and check "
            "server clock synchronization."))
    if der_info["public_key_type"] == "RSA" and \
            (der_info["public_key_size"] or 0) < 2048:
        findings.append(_finding(
            "tls-weak-public-key", "Weak RSA public key",
            "The certificate uses an RSA key smaller than 2048 bits.",
            "medium",
            f"RSA {der_info['public_key_size']} bits",
            "Reissue with at least RSA 2048 or an ECDSA P-256 key."))
    if der_info["signature_algorithm"] and \
            "sha1" in der_info["signature_algorithm"].lower():
        findings.append(_finding(
            "tls-weak-signature-algorithm",
            "Weak certificate signature algorithm",
            "The certificate is signed with SHA-1.",
            "medium", der_info["signature_algorithm"],
            "Reissue the certificate with SHA-256 or stronger."))
    if not findings:
        findings.append(_finding(
            "tls-certificate-valid", "Certificate verified",
            "The certificate chain and hostname verified "
            "successfully. This alone does not prove the website "
            "is fully secure.",
            "info",
            f"issuer={certificate['issuer']}; "
            f"expires={certificate['not_after']}",
            "Keep automated renewal in place.",
            category="tls-certificate"))
    return certificate, findings


# ---------------------------------------------------------- connection

def tls_info_from_socket(sock, hostname, now=None):
    """TLS section from an established, verified TLS socket."""
    version_raw = None
    cipher = None
    try:
        version_raw = sock.version()
    except Exception:
        version_raw = None
    try:
        cipher_tuple = sock.cipher()
        if cipher_tuple:
            cipher = {
                "name": cipher_tuple[0],
                "protocol": cipher_tuple[1],
                "secret_bits": cipher_tuple[2],
            }
    except Exception:
        cipher = None
    cert = {}
    der = None
    try:
        cert = sock.getpeercert() or {}
    except Exception:
        cert = {}
    try:
        der = sock.getpeercert(binary_form=True)
    except Exception:
        der = None
    certificate, findings = analyze_certificate(cert, der, hostname, now=now)
    version_name = _VERSION_NAMES.get(version_raw, version_raw)
    if version_raw in OBSOLETE_VERSIONS:
        findings.insert(0, _finding(
            "tls-obsolete-version", "Obsolete TLS version negotiated",
            f"The connection negotiated {version_name}, which is "
            "obsolete and must not be used.",
            "high", f"negotiated_version={version_name}",
            "Disable TLS 1.0/1.1 and require TLS 1.2 or newer."))
    return {
        "available": True,
        "tested": True,
        "hostname": hostname,
        "negotiated_version": version_name,
        "cipher_suite": cipher,
        "certificate": certificate,
        "findings": findings,
        "warnings": [],
    }


def classify_verification_error(message):
    """Classify an OpenSSL verification failure message.

    Returns (finding_id, title, severity, remediation).
    """
    text = (message or "").lower()
    if "expired" in text:
        return ("tls-certificate-expired", "Certificate expired",
                "high", "Renew the certificate and automate renewal.")
    if "not yet valid" in text or "notbefore" in text:
        return ("tls-certificate-not-yet-valid",
                "Certificate not yet valid", "high",
                "Install a currently valid certificate and check "
                "server clock synchronization.")
    if "hostname mismatch" in text or "doesn't match" in text \
            or "does not match" in text or "no appropriate" in text:
        return ("tls-hostname-mismatch",
                "Certificate hostname mismatch", "high",
                "Install a certificate whose SAN covers this hostname.")
    if "unable to get local issuer" in text \
            or "unable to verify the first certificate" in text:
        return ("tls-incomplete-chain",
                "Certificate chain could not be verified "
                "(possible missing intermediate)", "high",
                "Serve the full chain including intermediate "
                "certificates.")
    if "self-signed" in text or "self signed" in text \
            or "unable to get issuer" in text:
        return ("tls-untrusted-certificate",
                "Untrusted certificate", "high",
                "Install a certificate from a publicly trusted CA "
                "with the full chain.")
    return ("tls-verification-failed",
            "TLS certificate verification failed", "high",
            "Install a valid, trusted certificate for this hostname "
            "with the full chain.")


def tls_failure_info(hostname, error_message):
    """TLS section for a failed verified handshake.

    Certificate contents are unavailable (verification is never
    disabled to fetch them), so they are reported as null with the
    failure class as evidence.
    """
    finding_id, title, severity, remediation = \
        classify_verification_error(error_message)
    return {
        "available": False,
        "tested": True,
        "hostname": hostname,
        "negotiated_version": None,
        "cipher_suite": None,
        "certificate": None,
        "findings": [_finding(
            finding_id, title,
            "TLS certificate verification failed; the secure "
            "connection was refused. Certificate contents are not "
            "reported because verification is never disabled to "
            "inspect an invalid certificate.",
            severity,
            f"verification error: {error_message}",
            remediation)],
        "warnings": [],
    }


def tls_not_used_info(final_scheme, https_tested=False):
    """TLS section when the final connection was plain HTTP."""
    findings = []
    if final_scheme == "http":
        findings.append(_finding(
            "https-not-used", "HTTPS not used for final page",
            "The final response was served over plain HTTP. "
            "Whether HTTPS is available on this host was "
            + ("tested." if https_tested else
               "not separately probed; only the observed redirect "
               "behaviour is reported."),
            "high", "final_scheme=http",
            "Serve the site over HTTPS and redirect HTTP to HTTPS."))
    return {
        "available": False,
        "tested": https_tested,
        "hostname": None,
        "negotiated_version": None,
        "cipher_suite": None,
        "certificate": None,
        "findings": findings,
        "warnings": [],
    }
