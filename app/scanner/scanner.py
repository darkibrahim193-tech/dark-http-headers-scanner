"""HTTP fetching + full scan orchestration with SSRF protection.

DARK HTTP SECURITY HEADERS SCANNER v4.0.4 — DARK IBRAHIM
Passive header analysis only. Redirects are followed manually so every
hop is validated (scheme, DNS, IP) before it is requested.

Connection pinning (Phase 01, preserved)
----------------------------------------
Validation and connection are a single trust decision. For each hop,
``validate_url_detailed`` resolves the hostname once and validates
every resulting address; the TCP connection is then opened directly
to one of those validated IPs. The hostname is never handed to the
HTTP client for a second resolution, so DNS rebinding between
validation and connection cannot change the destination.

For HTTPS the TLS handshake uses the original (punycode) hostname for
SNI and certificate hostname verification against the system trust
store — verification is never disabled and there is no insecure
fallback. The HTTP ``Host`` header likewise carries the original
hostname (with explicit port when present).

Scanner engine (Phase 02)
-------------------------
* Headers only: the response body is never downloaded, so a large
  page cannot fail, slow, or exhaust memory in a header scan. The
  result records ``body_downloaded: False`` — a truncated body is
  never misrepresented as a complete one.
* Timeout semantics: ``timeout`` is a TOTAL wall-clock deadline for
  the whole scan (DNS + connect + TLS + response headers + all
  redirect hops), enforced with a monotonic clock. Each stage gets
  only the time remaining. It must be a finite positive number of
  seconds, at most ``MAX_TIMEOUT``.
* Redirects: 301/302/303/307/308, at most ``MAX_REDIRECTS`` hops,
  every destination fully revalidated and re-pinned, loops detected,
  HTTPS-to-HTTP downgrades recorded and reported as a finding.
* Errors: ``ScanError`` carries a stable machine-readable ``code``
  alongside the user-facing message (message text is unchanged in
  style for backward compatibility).
"""

import http.client
import math
import socket
import ssl
import time
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse

from .analyzer import (analyse_additional_headers, analyse_headers,
                       analyse_info_headers)
from .headers import INFO_HEADERS
from .scoring import build_findings, explain_score, grade_label, score_headers
from .tls_analyzer import (tls_failure_info, tls_info_from_socket,
                           tls_not_used_info)
from .validator import ValidatedURL, validate_url, validate_url_detailed

DEFAULT_TIMEOUT = 10
MAX_TIMEOUT = 120
MAX_REDIRECTS = 5
REDIRECT_STATUSES = (301, 302, 303, 307, 308)
MAX_RESPONSE_SIZE = 1_048_576  # kept for compatibility; body is not read
USER_AGENT = "DARK-IBRAHIM-Headers-Scanner/4.0.4 (+https://github.com/darkibrahim193-tech/dark-http-headers-scanner)"


class ScanError(Exception):
    """User-facing scan failure (safe message, no internals leaked).

    ``code`` is a stable machine-readable category, e.g.
    ``blocked_destination``, ``read_timeout``, ``redirect_loop``.
    """

    def __init__(self, message, code="scan_failed", tls=None):
        super().__init__(message)
        self.code = code
        # Structured TLS failure section when applicable (Phase 05).
        self.tls = tls


class _Response:
    """Minimal response: status + headers (body is never read)."""

    def __init__(self, status_code, header_pairs, tls=None):
        self.status_code = status_code
        self.tls = tls
        self.header_pairs = header_pairs  # list[(name, value)], duplicates kept
        headers = {}
        for name, value in header_pairs:
            if name in headers:
                headers[name] = headers[name] + ", " + value
            else:
                headers[name] = value
        self.headers = headers

    def header(self, name):
        """First value of a header, case-insensitive, or None."""
        name = name.lower()
        for key, value in self.header_pairs:
            if key.lower() == name:
                return value
        return None

    @property
    def content_length(self):
        """Declared Content-Length as int, or None if missing/malformed."""
        raw = self.header("Content-Length")
        if raw is None:
            return None
        try:
            value = int(raw.strip())
        except (ValueError, AttributeError):
            return None
        return value if value >= 0 else None


def _validate_timeout(timeout):
    """Return timeout as float seconds, or raise ScanError."""
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ScanError(
            "Timeout must be a positive number of seconds.",
            code="invalid_timeout",
        )
    value = float(timeout)
    if math.isnan(value) or math.isinf(value) or value <= 0:
        raise ScanError(
            "Timeout must be a positive number of seconds.",
            code="invalid_timeout",
        )
    if value > MAX_TIMEOUT:
        raise ScanError(
            f"Timeout must not exceed {MAX_TIMEOUT} seconds.",
            code="invalid_timeout",
        )
    return value


def _remaining(deadline, stage):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise ScanError(
            f"Scan timed out during {stage}.", code="scan_timeout"
        )
    return remaining


def _open_pinned_connection(validated, deadline, tls_analysis=True):
    """Open a TCP (and, for HTTPS, TLS) connection to a validated IP.

    Tries each validated address in order for connection-level
    failures. TLS verification failure aborts immediately — there is
    no fallback to another address or to plaintext.
    """
    last_error = None
    for ip in validated.ips:
        remaining = _remaining(deadline, "connection")
        try:
            sock = socket.create_connection(
                (ip, validated.port), timeout=remaining
            )
        except (socket.timeout, TimeoutError):
            last_error = ScanError(
                "Connection timed out.", code="connection_timeout"
            )
            continue
        except ConnectionRefusedError:
            last_error = ScanError(
                "Connection refused by the server.",
                code="connection_refused",
            )
            continue
        except OSError:
            last_error = ScanError(
                "Could not connect to the server.",
                code="connection_failed",
            )
            continue
        if not validated.is_https:
            return sock, None
        # TLS with SNI + certificate verification for the ORIGINAL
        # hostname, over the pinned-IP socket.
        context = ssl.create_default_context()
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        try:
            sock.settimeout(_remaining(deadline, "TLS handshake"))
            tls_sock = context.wrap_socket(
                sock, server_hostname=validated.hostname)
            if not tls_analysis:
                # Verification already happened; only detail
                # collection is skipped, clearly represented.
                return tls_sock, {
                    "available": True, "tested": False,
                    "disabled": True, "hostname": validated.hostname,
                    "negotiated_version": None, "cipher_suite": None,
                    "certificate": None, "findings": [],
                    "warnings": ["TLS analysis disabled by "
                                 "configuration; certificate "
                                 "verification still enforced."],
                }
            # Capture TLS facts from this same verified connection.
            return tls_sock, tls_info_from_socket(
                tls_sock, validated.hostname)
        except ssl.SSLCertVerificationError as exc:
            sock.close()
            raise ScanError(
                "TLS certificate verification failed for this site.",
                code="tls_verification_failed",
                tls=tls_failure_info(validated.hostname, str(exc)),
            )
        except ssl.SSLError:
            sock.close()
            raise ScanError(
                "TLS connection failed for this site.", code="tls_failed"
            )
        except (socket.timeout, TimeoutError):
            sock.close()
            raise ScanError(
                "Connection timed out.", code="connection_timeout"
            )
        except ScanError:
            sock.close()
            raise
        except OSError:
            sock.close()
            raise ScanError(
                "Could not connect to the server.",
                code="connection_failed",
            )
    if last_error is not None:
        raise last_error
    raise ScanError(
        "Could not connect to the server.", code="connection_failed"
    )


def _safe_get(validated, deadline=None, timeout=None,
              tls_analysis=True):
    """One GET to a validated, pinned destination. Headers only.

    ``validated`` must be a ValidatedURL from validate_url_detailed —
    a bare URL string is refused so no code path can re-resolve a
    hostname at connect time. ``deadline`` is a monotonic timestamp;
    alternatively ``timeout`` gives seconds from now.
    """
    if not isinstance(validated, ValidatedURL):
        raise ScanError(
            "Internal error: destination was not validated.",
            code="internal_error",
        )
    if deadline is None:
        seconds = timeout if timeout is not None else DEFAULT_TIMEOUT
        deadline = time.monotonic() + seconds
    sock, tls_info = _open_pinned_connection(
        validated, deadline, tls_analysis=tls_analysis)
    conn = http.client.HTTPConnection(
        validated.hostname, validated.port,
        timeout=_remaining(deadline, "request"),
    )
    conn.sock = sock  # pre-connected to the validated IP; no re-resolution
    try:
        sock.settimeout(_remaining(deadline, "request"))
        conn.putrequest(
            "GET", validated.request_target,
            skip_host=True, skip_accept_encoding=True,
        )
        conn.putheader("Host", validated.host_header)
        conn.putheader("User-Agent", USER_AGENT)
        conn.putheader("Accept", "*/*")
        # Identity encoding: we never read the body, and this avoids
        # compressed-body handling entirely.
        conn.putheader("Accept-Encoding", "identity")
        conn.putheader("Connection", "close")
        conn.endheaders()
        sock.settimeout(_remaining(deadline, "response"))
        resp = conn.getresponse()
        # Headers only: the body is deliberately not read, so large,
        # compressed, or malformed-Content-Length responses cannot
        # fail or slow the scan.
        return _Response(resp.status, resp.getheaders(), tls=tls_info)
    except ScanError:
        raise
    except (socket.timeout, TimeoutError):
        raise ScanError(
            "The server took too long to respond.", code="read_timeout"
        )
    except ssl.SSLCertVerificationError:
        raise ScanError(
            "TLS certificate verification failed for this site.",
            code="tls_verification_failed",
        )
    except ssl.SSLError:
        raise ScanError(
            "TLS connection failed for this site.", code="tls_failed"
        )
    except http.client.HTTPException:
        raise ScanError(
            "The server sent a malformed HTTP response.",
            code="malformed_response",
        )
    except (ConnectionError, OSError):
        raise ScanError(
            "Request failed. The site may be unreachable.",
            code="connection_failed",
        )
    finally:
        conn.close()


def _classify_validation_error(message):
    text = message.lower()
    if "blocked" in text:
        return "blocked_destination"
    if "could not resolve" in text or "dns resolution timed out" in text:
        return "dns_failure"
    if "only http" in text:
        return "unsupported_protocol"
    return "invalid_url"


def _validate_hop(url):
    """Validate one URL before requesting it. Returns normalized URL.

    Kept for backward compatibility; scan_url uses
    ``_validate_hop_detailed`` so the connection can pin validated IPs.
    """
    ok, err, normalized = validate_url(url)
    if not ok:
        raise ScanError(err, code=_classify_validation_error(err))
    return normalized


def _validate_hop_detailed(url, deadline=None, dns_timeout=None):
    """Validate one hop and return its ValidatedURL (with pinned IPs)."""
    effective_dns_timeout = dns_timeout
    if deadline is not None:
        cap = dns_timeout if dns_timeout is not None else 5.0
        effective_dns_timeout = min(
            cap, _remaining(deadline, "DNS resolution"))
    ok, err, validated = validate_url_detailed(
        url, dns_timeout=effective_dns_timeout)
    if not ok:
        raise ScanError(err, code=_classify_validation_error(err))
    return validated


def scan_url(raw_url, timeout=DEFAULT_TIMEOUT, dns_timeout=None,
             max_redirects=None, tls_analysis=True):
    """Scan a URL. Returns a full result dict (JSON-serialisable).

    ``timeout`` is a total wall-clock deadline in seconds for the
    entire scan, including DNS, TLS, and every redirect hop.
    ``dns_timeout`` caps each DNS resolution, ``max_redirects``
    caps redirect hops, and ``tls_analysis=False`` skips TLS
    detail collection (certificate verification still happens).
    """
    timeout = _validate_timeout(timeout)
    if max_redirects is None:
        max_redirects = MAX_REDIRECTS
    if isinstance(max_redirects, bool) or not isinstance(max_redirects, int) \
            or not 0 <= max_redirects <= 10:
        raise ScanError("max_redirects must be between 0 and 10.",
                        code="invalid_timeout")
    started = time.time()
    deadline = time.monotonic() + timeout
    try:
        return _scan(raw_url, started, deadline,
                     dns_timeout=dns_timeout,
                     max_redirects=max_redirects,
                     tls_analysis=tls_analysis)
    except ScanError:
        raise
    except Exception as exc:  # never leak internals to normal users
        raise ScanError(
            "Scan failed due to an unexpected error.",
            code="internal_error",
        ) from exc


def _scan(raw_url, started, deadline, dns_timeout=None,
          max_redirects=MAX_REDIRECTS, tls_analysis=True):
    validated = _validate_hop_detailed(
        raw_url, deadline=deadline, dns_timeout=dns_timeout)
    redirects = []
    warnings = []
    https_downgrade = False
    visited = {validated.url}
    tls_hops = []
    response = None
    final_url = validated.url

    for hop in range(max_redirects + 1):
        response = _safe_get(validated, deadline,
                             tls_analysis=tls_analysis)
        final_url = validated.url
        tls_hops.append({
            "url": validated.url,
            "scheme": "https" if validated.is_https else "http",
            "tls_version": (response.tls or {}).get("negotiated_version"),
        })
        status = response.status_code
        if status not in REDIRECT_STATUSES:
            break
        location = response.header("Location")
        if location is None or not location.strip():
            warnings.append(
                f"Redirect response ({status}) had no Location header; "
                "treated as the final response."
            )
            break
        if hop == max_redirects:
            raise ScanError(
                f"Too many redirects (limit: {max_redirects}).",
                code="redirect_limit",
            )
        nxt = urljoin(validated.url, location.strip())
        # Complete revalidation (scheme, parsing, DNS, IP policy) of
        # the redirect destination before it is requested. A blocked
        # or malformed destination is never connected to.
        try:
            next_validated = _validate_hop_detailed(
                nxt, deadline=deadline, dns_timeout=dns_timeout)
        except ScanError as exc:
            if exc.code == "blocked_destination":
                raise
            raise ScanError(
                f"Invalid redirect destination: {exc}",
                code="invalid_redirect",
            ) from exc
        if next_validated.url in visited:
            raise ScanError(
                "Redirect loop detected.", code="redirect_loop"
            )
        downgrade = validated.is_https and not next_validated.is_https
        if downgrade:
            https_downgrade = True
            warnings.append(
                "Redirect downgrades HTTPS to HTTP: "
                f"{validated.url} -> {next_validated.url}"
            )
        redirects.append({
            "from": validated.url,
            "to": next_validated.url,
            "status": status,
            "https_downgrade": downgrade,
        })
        visited.add(next_validated.url)
        validated = next_validated

    if response is None:
        raise ScanError(
            "No response received from the server.",
            code="connection_failed",
        )

    elapsed_ms = int((time.time() - started) * 1000)
    headers = dict(response.headers)
    final_parsed = urlparse(final_url)
    is_https = final_parsed.scheme.lower() == "https"

    # Pass raw pairs so duplicate headers (multiple CSP, Set-Cookie)
    # reach the analyzer intact instead of comma-joined.
    analysis = analyse_headers(response.header_pairs, is_https)
    score, grade, deductions, breakdown = score_headers(analysis, is_https)
    lowered = {k.lower(): v for k, v in headers.items()}
    server_info = "; ".join(
        f"{h}: {lowered[h.lower()]}" for h in INFO_HEADERS if h.lower() in lowered
    ) or None
    info_disclosure = analyse_info_headers(response.header_pairs)
    # Only a versioned banner becomes a finding; a generic/masked
    # value stays an informational observation (Phase 03 accuracy).
    versioned = [d for d in info_disclosure if d["version_disclosed"]]
    finding_server_info = "; ".join(
        f"{d['header']}: {d['value']}" for d in versioned) or None
    additional_analysis = analyse_additional_headers(
        response.header_pairs, is_https)
    findings = build_findings(analysis, is_https, response.status_code,
                              finding_server_info)
    if https_downgrade:
        findings.insert(0, {
            "title": "HTTPS downgrade redirect",
            "severity": "high",
            "header": "HTTPS",
            "status": "warning",
            "details": (
                "The site redirects from HTTPS to plain HTTP, so the "
                "final page and its headers can be read or modified "
                "in transit."
            ),
            "recommendation": (
                "Serve the final page over HTTPS and redirect HTTP "
                "traffic to HTTPS, never the reverse."
            ),
        })

    present = [n for n, r in analysis.items() if r["status"] in ("good", "warning")]
    missing = [n for n, r in analysis.items() if r["status"] == "missing"]
    misconfigured = [n for n, r in analysis.items() if r["status"] in ("warning", "bad")]

    # Phase 05 TLS section: final-hop TLS facts (captured on the
    # verified pinned connection) plus observed redirect security.
    schemes = [hop["scheme"] for hop in tls_hops]
    transitions = list(zip(schemes, schemes[1:]))
    redirect_security = {
        "chain_schemes": schemes,
        "http_to_https": ("http", "https") in transitions,
        "https_to_https": ("https", "https") in transitions,
        "https_downgrade": https_downgrade,
        "final_scheme": schemes[-1] if schemes else None,
        "hops": tls_hops,
    }
    if response.tls is not None:
        tls_section = dict(response.tls)
        tls_section["findings"] = list(response.tls["findings"])
    else:
        tls_section = tls_not_used_info(
            redirect_security["final_scheme"],
            https_tested="https" in schemes)
    if https_downgrade:
        tls_section["findings"].insert(0, {
            "finding_id": "https-downgrade-redirect",
            "title": "HTTPS to HTTP downgrade redirect",
            "description": (
                "An HTTPS URL redirected to plain HTTP, so the "
                "final page can be read or modified in transit."),
            "severity": "high",
            "evidence": f"chain_schemes={schemes}",
            "remediation": (
                "Serve the final page over HTTPS; never redirect "
                "HTTPS to HTTP."),
            "confidence": "high",
            "category": "tls-redirect",
        })
    elif redirect_security["http_to_https"]:
        tls_section["findings"].append({
            "finding_id": "http-to-https-redirect",
            "title": "HTTP redirects to HTTPS",
            "description": (
                "Observed behaviour: the HTTP URL redirected to "
                "HTTPS. This does not prove every HTTP path is "
                "enforced identically."),
            "severity": "info",
            "evidence": f"chain_schemes={schemes}",
            "remediation": "Keep HTTP-to-HTTPS enforcement in place.",
            "confidence": "high",
            "category": "tls-redirect",
        })
    tls_section["redirect_security"] = redirect_security

    target = raw_url.strip() if isinstance(raw_url, str) else str(raw_url)
    return {
        "target_url": target,
        "final_url": final_url,
        "scan_time": datetime.now(timezone.utc).isoformat(),
        "status_code": response.status_code,
        "is_https": is_https,
        "elapsed_ms": elapsed_ms,
        "redirects": redirects,
        "redirect_count": len(redirects),
        "server": server_info,
        "headers": analysis,
        "present_headers": present,
        "missing_headers": missing,
        "misconfigured_headers": misconfigured,
        "score": score,
        "grade": grade,
        "grade_label": grade_label(grade),
        "deductions": deductions,
        "breakdown": breakdown,
        "findings": findings,
        "raw_headers": headers,
        # Phase 02 additive metadata (backward compatible):
        "raw_header_pairs": [[k, v] for k, v in response.header_pairs],
        "content_length": response.content_length,
        "content_type": response.header("Content-Type"),
        "content_encoding": response.header("Content-Encoding"),
        "body_downloaded": False,
        "https_downgrade": https_downgrade,
        "warnings": warnings,
        # Phase 03 additive, unscored analysis:
        "info_disclosure": info_disclosure,
        "additional_analysis": additional_analysis,
        # Phase 04 additive score arithmetic:
        "score_explanation": explain_score(analysis, is_https),
        # Phase 05 additive TLS/HTTPS analysis:
        "tls": tls_section,
    }
