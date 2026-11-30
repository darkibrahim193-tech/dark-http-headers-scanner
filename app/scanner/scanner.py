"""HTTP fetching + full scan orchestration with SSRF protection.

DARK HTTP SECURITY HEADERS SCANNER v4.0.4 — DARK IBRAHIM
Passive header analysis only. Redirects are followed manually so every
hop is validated (scheme, DNS, IP) before it is requested.
"""

import time
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse

import requests

from .analyzer import analyse_headers
from .headers import INFO_HEADERS
from .scoring import build_findings, grade_label, score_headers
from .validator import resolve_and_validate, validate_url

DEFAULT_TIMEOUT = 10
MAX_REDIRECTS = 5
MAX_RESPONSE_SIZE = 1_048_576  # 1 MB — we only need headers, not the body
USER_AGENT = "DARK-IBRAHIM-Headers-Scanner/4.0.4 (+https://github.com/darkibrahim193-tech/dark-http-headers-scanner)"


class ScanError(Exception):
    """User-facing scan failure (safe message, no internals leaked)."""


def _safe_get(url, timeout):
    """One GET with streaming + size cap. Caller validates the URL first."""
    resp = requests.get(
        url,
        timeout=timeout,
        allow_redirects=False,
        verify=True,  # TLS verification ON by default
        headers={"User-Agent": USER_AGENT},
        stream=True,
    )
    # Read at most MAX_RESPONSE_SIZE bytes of body, then close.
    try:
        body = resp.raw.read(MAX_RESPONSE_SIZE + 1, decode_content=False)
        if len(body) > MAX_RESPONSE_SIZE:
            raise ScanError("Response body exceeds the 1 MB limit.")
    finally:
        resp.close()
    return resp


def _validate_hop(url):
    """Validate one URL before requesting it (initial URL or redirect target)."""
    ok, err, normalized = validate_url(url)
    if not ok:
        raise ScanError(err)
    return normalized


def scan_url(raw_url, timeout=DEFAULT_TIMEOUT):
    """Scan a URL. Returns a full result dict (JSON-serialisable)."""
    started = time.time()
    url = _validate_hop(raw_url)
    redirects = []
    current = url
    response = None
    final_url = url

    for hop in range(MAX_REDIRECTS + 1):
        current = _validate_hop(current)
        try:
            response = _safe_get(current, timeout)
        except requests.exceptions.SSLError:
            raise ScanError("TLS certificate verification failed for this site.")
        except requests.exceptions.ConnectTimeout:
            raise ScanError("Connection timed out.")
        except requests.exceptions.ReadTimeout:
            raise ScanError("The server took too long to respond.")
        except requests.exceptions.ConnectionError:
            raise ScanError("Could not connect to the server.")
        except requests.exceptions.TooManyRedirects:
            raise ScanError("Too many redirects.")
        except requests.exceptions.RequestException:
            raise ScanError("Request failed. The site may be unreachable.")
        except ScanError:
            raise
        final_url = current
        status = response.status_code
        if status in (301, 302, 303, 307, 308):
            location = response.headers.get("Location")
            if location is None or hop == MAX_REDIRECTS:
                if location is None:
                    break
                raise ScanError(f"Too many redirects (limit: {MAX_REDIRECTS}).")
            nxt = urljoin(current, location)
            redirects.append({"from": current, "to": nxt, "status": status})
            current = nxt
            continue
        break

    if response is None:
        raise ScanError("No response received from the server.")

    elapsed_ms = int((time.time() - started) * 1000)
    headers = dict(response.headers)
    final_parsed = urlparse(final_url)
    is_https = final_parsed.scheme.lower() == "https"

    analysis = analyse_headers(headers, is_https)
    score, grade, deductions, breakdown = score_headers(analysis, is_https)
    server_info = "; ".join(
        f"{h}: {headers[h]}" for h in INFO_HEADERS if h in headers
    ) or None
    findings = build_findings(analysis, is_https, response.status_code, server_info)

    present = [n for n, r in analysis.items() if r["status"] in ("good", "warning")]
    missing = [n for n, r in analysis.items() if r["status"] == "missing"]
    misconfigured = [n for n, r in analysis.items() if r["status"] in ("warning", "bad")]

    return {
        "target_url": raw_url.strip(),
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
    }
