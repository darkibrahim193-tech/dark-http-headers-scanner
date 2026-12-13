"""Web routes + JSON API + report downloads (Phase 07).

DARK HTTP SECURITY HEADERS SCANNER v4.0.4 — DARK IBRAHIM

Rate limiting: thread-safe sliding window, 30 page loads/min/IP and
10 scans (or scan-backed reports)/min/IP. Storage is process-local:
with multiple Gunicorn workers each worker counts separately, so the
effective limit is roughly limit x workers. A shared backend such as
Redis would be needed for global limits; it is not mandatory.

Client IP is the direct peer address. Proxy headers are honoured
only when TRUSTED_PROXY_HOPS is explicitly configured (see
app/__init__.py), so X-Forwarded-For cannot be spoofed by default.

Responses: existing fields are preserved. Success adds
``success: true`` and ``request_id``; errors are
``{success: false, error, error_code, request_id}`` where ``error``
remains the human-readable message existing consumers already read.
"""
import math
import uuid
from io import BytesIO

from flask import (Blueprint, Response, current_app, g, jsonify,
                   render_template, request, send_file)

from .rate_limit import RateLimiter
from .reports import (generate_html_report, generate_json_report,
                      generate_pdf_report, generate_txt_report)
from .reports.common import ReportError, safe_filename
from .scanner import ScanError, scan_url
from .scanner.validator import validate_url

bp = Blueprint("main", __name__)

RATE_LIMIT_WINDOW = 60
RATE_LIMIT_SCANS = 10
RATE_LIMIT_PAGES = 30
MAX_URL_LENGTH = 2048
MAX_SCAN_TIMEOUT = 120

_limiter = RateLimiter()
# Backward-compatible alias used by older tests/tools.
_hits = _limiter


def _request_id():
    if not hasattr(g, "request_id"):
        g.request_id = uuid.uuid4().hex
    return g.request_id


def _error(message, status, error_code, retry_after=None):
    response = jsonify({
        "success": False,
        "error": message,
        "error_code": error_code,
        "request_id": _request_id(),
    })
    response.status_code = status
    if retry_after is not None:
        response.headers["Retry-After"] = str(retry_after)
    return response


def _client_ip():
    # Direct peer only. When trusted proxies are configured,
    # ProxyFix has already rewritten remote_addr from the trusted
    # hop count; arbitrary X-Forwarded-For is otherwise ignored.
    return request.remote_addr or "unknown"


def _check_rate_limit(kind, limit):
    """Return a 429 response, or None when the request may proceed."""
    allowed, retry_after, _remaining = _limiter.check(
        f"{kind}:{_client_ip()}", limit, RATE_LIMIT_WINDOW)
    if allowed:
        return None
    return _error(
        f"Rate limit exceeded: max {limit} {kind} requests per "
        "minute per IP. Please wait.",
        429, "rate_limited", retry_after=retry_after)


def _scan_limit():
    return int(current_app.config.get("RATE_LIMIT_SCANS",
                                      RATE_LIMIT_SCANS))


def _report_limit():
    return int(current_app.config.get("RATE_LIMIT_REPORTS",
                                      _scan_limit()))


def _scan_kwargs(timeout=None):
    config = current_app.config
    return {
        "timeout": timeout if timeout is not None
        else config.get("SCAN_TIMEOUT", 10),
        "dns_timeout": config.get("DNS_TIMEOUT"),
        "max_redirects": config.get("MAX_REDIRECTS"),
        "tls_analysis": config.get("TLS_ANALYSIS_ENABLED", True),
    }


def _page_limit():
    return int(current_app.config.get("RATE_LIMIT_PAGES",
                                      RATE_LIMIT_PAGES))


@bp.before_app_request
def _assign_request_id():
    _request_id()


@bp.after_app_request
def _security_headers(response):
    response.headers.setdefault("X-Request-ID", _request_id())
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault(
        "Permissions-Policy",
        "camera=(), microphone=(), geolocation=(), payment=()")
    response.headers.setdefault(
        "Cross-Origin-Opener-Policy", "same-origin")
    response.headers.setdefault(
        "Cross-Origin-Resource-Policy", "same-origin")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "connect-src 'self'; object-src 'none'; base-uri 'self'; "
        "frame-ancestors 'none'; form-action 'self'")
    if request.is_secure:
        response.headers.setdefault(
            "Strict-Transport-Security",
            "max-age=31536000; includeSubDomains")
    return response


@bp.route("/")
def index():
    limited = _check_rate_limit("page", _page_limit())
    if limited is not None:
        return limited
    return render_template("index.html")


@bp.route("/health")
def health():
    # Minimal, lightweight, no configuration or environment details.
    return jsonify({
        "success": True,
        "status": "ok",
        "tool": "dark-http-headers-scanner",
        "version": "4.0.4",
        "request_id": _request_id(),
    })


def _parse_scan_request():
    """Validate the scan request. Returns (url, timeout, error)."""
    content_type = (request.content_type or "").split(";")[0].strip()
    data = {}
    if content_type == "application/json":
        data = request.get_json(silent=True)
        if data is None:
            return None, None, _error(
                "Request body must be valid JSON.", 400, "invalid_json")
        if not isinstance(data, dict):
            return None, None, _error(
                "JSON body must be an object.", 400, "invalid_json")
    elif content_type in ("application/x-www-form-urlencoded",
                          "multipart/form-data", ""):
        data = request.form.to_dict()
    else:
        return None, None, _error(
            "Content-Type must be application/json or form data.",
            415, "unsupported_media_type")
    url = data.get("url")
    if url is None or (isinstance(url, str) and not url.strip()):
        return None, None, _error("URL is required.", 400, "missing_url")
    if not isinstance(url, str):
        return None, None, _error(
            "URL must be a string.", 400, "invalid_url")
    url = url.strip()
    if len(url) > MAX_URL_LENGTH:
        return None, None, _error(
            "URL is too long.", 400, "invalid_url")
    timeout = data.get("timeout",
                           current_app.config.get("SCAN_TIMEOUT", 10))
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        return None, None, _error(
            "Timeout must be a number of seconds.", 400,
            "invalid_timeout")
    timeout = float(timeout)
    if math.isnan(timeout) or math.isinf(timeout) \
            or timeout <= 0 or timeout > MAX_SCAN_TIMEOUT:
        return None, None, _error(
            f"Timeout must be between 1 and {MAX_SCAN_TIMEOUT} "
            "seconds.", 400, "invalid_timeout")
    ok, err, _ = validate_url(url)
    if not ok:
        return None, None, _error(err, 400, "invalid_url")
    return url, timeout, None


@bp.route("/api/scan", methods=["POST"])
def api_scan():
    # Validate first: invalid requests do not consume scan capacity.
    url, timeout, error = _parse_scan_request()
    if error is not None:
        return error
    limited = _check_rate_limit("scan", _scan_limit())
    if limited is not None:
        return limited
    try:
        result = scan_url(url, **_scan_kwargs(timeout))
    except ScanError as exc:
        payload = {
            "success": False,
            "error": str(exc),
            "error_code": getattr(exc, "code", "scan_failed"),
            "request_id": _request_id(),
        }
        if getattr(exc, "tls", None) is not None:
            payload["tls"] = exc.tls
        return jsonify(payload), 502
    except Exception:  # never leak internals
        return _error("Scan failed due to an unexpected error.",
                      500, "internal_error")
    response = dict(result)
    response["success"] = True
    response["request_id"] = _request_id()
    return jsonify(response)


@bp.route("/report/<fmt>", methods=["GET", "POST"])
def report(fmt):
    fmt = fmt.lower()
    if fmt not in ("html", "json", "txt", "pdf"):
        return _error("Format must be html, json, txt or pdf.",
                      400, "invalid_format")
    # POST with an existing scan result reuses it — no new network
    # scan just to render another format (Phase 06). Rendering is
    # still rate-limited as an expensive operation.
    if request.method == "POST":
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return _error("Request body must be valid JSON.",
                          400, "invalid_json")
        candidate = payload.get("result", payload)
        if not isinstance(candidate, dict) \
                or not candidate.get("target_url"):
            return _error(
                "Provide the scan result as JSON to generate a "
                "report from it.", 400, "invalid_result")
        result = candidate
        limited = _check_rate_limit("report", _report_limit())
        if limited is not None:
            return limited
    else:
        url = (request.args.get("url") or "").strip()
        if not url:
            return _error("Add ?url=https://example.com to the link.",
                          400, "missing_url")
        if len(url) > MAX_URL_LENGTH:
            return _error("URL is too long.", 400, "invalid_url")
        ok, err, _ = validate_url(url)
        if not ok:
            return _error(err, 400, "invalid_url")
        limited = _check_rate_limit("scan", _scan_limit())
        if limited is not None:
            return limited
        try:
            result = scan_url(url, **_scan_kwargs())
        except ScanError as exc:
            return _error(str(exc), 502,
                          getattr(exc, "code", "scan_failed"))
        except Exception:
            return _error("Scan failed due to an unexpected error.",
                          500, "internal_error")
    filename = safe_filename(result, fmt)
    disposition = f'attachment; filename="{filename}"'
    try:
        if fmt == "json":
            return Response(generate_json_report(result),
                            mimetype="application/json",
                            headers={"Content-Disposition": disposition})
        if fmt == "txt":
            return Response(generate_txt_report(result),
                            mimetype="text/plain; charset=utf-8",
                            headers={"Content-Disposition": disposition})
        if fmt == "html":
            return Response(generate_html_report(result),
                            mimetype="text/html; charset=utf-8",
                            headers={"Content-Disposition": disposition})
        pdf = generate_pdf_report(result)
    except ReportError as exc:
        return _error(str(exc), 400, "invalid_result")
    except Exception:  # structured error, no traceback/secrets
        return _error("Report generation failed.", 500,
                      "report_failed")
    return send_file(BytesIO(pdf), mimetype="application/pdf",
                     as_attachment=True, download_name=filename)


@bp.app_errorhandler(400)
def bad_request(_e):
    return _error("Bad request.", 400, "bad_request")


@bp.app_errorhandler(404)
def not_found(_e):
    return _error("Not found.", 404, "not_found")


@bp.app_errorhandler(405)
def method_not_allowed(_e):
    return _error("Method not allowed.", 405, "method_not_allowed")


@bp.app_errorhandler(413)
def payload_too_large(_e):
    return _error("Request body is too large.", 413,
                  "payload_too_large")


@bp.app_errorhandler(500)
def internal_error(_e):
    return _error("Internal server error.", 500, "internal_error")
