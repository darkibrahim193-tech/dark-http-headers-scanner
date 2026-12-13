"""Shared, safe report helpers (Phase 06).

DARK HTTP SECURITY HEADERS SCANNER v4.0.4 — DARK IBRAHIM

All four report formats read the SAME scan result through these
helpers. Scores are never recalculated here, missing data is shown
explicitly as "Not available", and untrusted strings are escaped by
each format's renderer.
"""

import re
from datetime import datetime, timezone
from urllib.parse import urlparse

TOOL_NAME = "DARK HTTP SECURITY HEADERS SCANNER"
TOOL_VERSION = "4.0.4"
DEVELOPER = "DARK IBRAHIM"
NOT_AVAILABLE = "Not available"

LIMITATIONS = [
    "Passive header and TLS inspection of the observed response "
    "only; this is not a full penetration test.",
    "A missing or weak security header is a configuration finding, "
    "not by itself proof of an exploitable vulnerability.",
    "A valid TLS certificate does not by itself prove a website "
    "is fully secure.",
    "Certificate revocation (OCSP/CRL) was not checked.",
    "Only the negotiated TLS version was observed; supported "
    "versions were not enumerated.",
]


class ReportError(ValueError):
    """Raised when a scan result cannot be turned into a report."""


def validate_result(result):
    if not isinstance(result, dict):
        raise ReportError("Scan result must be an object.")
    return result


def text(value, default=NOT_AVAILABLE):
    if value is None or value == "":
        return default
    return str(value)


def generated_at(result):
    """Report generation timestamp (UTC ISO), stable if supplied."""
    supplied = result.get("report_generated_at")
    if supplied:
        return str(supplied)
    return datetime.now(timezone.utc).isoformat()


def severity_counts(result):
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0,
              "info": 0}
    for finding in result.get("findings") or []:
        severity = str(finding.get("severity", "info")).lower()
        if severity in counts:
            counts[severity] += 1
    tls = result.get("tls") or {}
    for finding in tls.get("findings") or []:
        severity = str(finding.get("severity", "info")).lower()
        if severity in counts:
            counts[severity] += 1
    return counts


def executive_summary(result):
    score = result.get("score")
    grade = result.get("grade")
    missing = result.get("missing_headers") or []
    misconfigured = result.get("misconfigured_headers") or []
    counts = severity_counts(result)
    serious = counts["critical"] + counts["high"]
    parts = []
    if score is not None:
        parts.append(
            f"The target scored {score}/100 (grade {text(grade)} — "
            f"{text(result.get('grade_label'))}) for HTTP security "
            "header configuration.")
    parts.append(
        f"{len(missing)} of 9 checked headers are missing and "
        f"{len(misconfigured)} are weak or misconfigured.")
    if serious:
        parts.append(
            f"{serious} high/critical-severity finding(s) need "
            "attention first.")
    if result.get("is_https"):
        tls = result.get("tls") or {}
        version = tls.get("negotiated_version")
        parts.append(
            "The final page was served over HTTPS"
            + (f" ({version})." if version else "."))
    else:
        parts.append(
            "The final page was served over plain HTTP, which "
            "limits the protection headers can provide.")
    return " ".join(parts)


def tls_lines(result):
    """(label, value) pairs describing TLS, explicit when unavailable."""
    tls = result.get("tls")
    if not isinstance(tls, dict):
        return [("TLS analysis", NOT_AVAILABLE + " (not in scan result)")]
    lines = [
        ("HTTPS used (final page)",
         "Yes" if tls.get("available") else "No"),
        ("TLS tested", "Yes" if tls.get("tested") else "No"),
        ("Negotiated version", text(tls.get("negotiated_version"))),
    ]
    cipher = tls.get("cipher_suite")
    if isinstance(cipher, dict):
        lines.append(("Cipher suite", text(cipher.get("name"))))
    else:
        lines.append(("Cipher suite", NOT_AVAILABLE))
    cert = tls.get("certificate")
    if isinstance(cert, dict):
        lines += [
            ("Certificate subject", text(cert.get("subject"))),
            ("Certificate issuer", text(cert.get("issuer"))),
            ("Subject Alternative Names",
             ", ".join(cert.get("san") or []) or NOT_AVAILABLE),
            ("Valid from", text(cert.get("not_before"))),
            ("Valid until", text(cert.get("not_after"))),
            ("Days remaining", text(cert.get("days_remaining"))),
            ("Hostname match",
             "Yes" if cert.get("hostname_match") else "No"),
            ("Chain verified",
             "Yes" if cert.get("chain_verified") else "No"),
            ("Signature algorithm",
             text(cert.get("signature_algorithm"))),
            ("Public key",
             " ".join(str(x) for x in (
                 cert.get("public_key_type"),
                 cert.get("public_key_size"),
                 cert.get("public_key_curve")) if x) or NOT_AVAILABLE),
        ]
    else:
        lines.append(("Certificate", NOT_AVAILABLE))
    redirect = tls.get("redirect_security") or {}
    if redirect:
        lines.append((
            "Redirect chain",
            " -> ".join(redirect.get("chain_schemes") or [])
            or NOT_AVAILABLE))
        lines.append((
            "HTTP to HTTPS redirect",
            "Yes" if redirect.get("http_to_https") else "No"))
        lines.append((
            "HTTPS downgrade",
            "Yes" if redirect.get("https_downgrade") else "No"))
    return lines


def safe_filename(result, fmt):
    """Safe download filename from the target hostname."""
    target = str(result.get("final_url") or result.get("target_url")
                 or "")
    host = urlparse(target).hostname or ""
    slug = re.sub(r"[^a-z0-9.-]+", "-", host.lower()).strip("-.")
    slug = slug.replace("..", ".")[:60].strip("-.") or "target"
    return f"dark-headers-report-{slug}.{fmt}"


def sanitize_json_value(value):
    """Recursively convert to JSON-safe primitives."""
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, dict):
        return {str(k): sanitize_json_value(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [sanitize_json_value(v) for v in value]
    return str(value)
