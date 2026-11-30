"""Web routes + JSON API + report downloads.

DARK HTTP SECURITY HEADERS SCANNER v4.0.4 — DARK IBRAHIM
Rate limiting: simple in-memory sliding window (60s), 10 scans/IP/min
for the API and 20 page loads/min. Enough for a small public scanner;
use a reverse proxy / Redis limiter for heavy production traffic.
"""
import time
from collections import defaultdict, deque

from flask import (Blueprint, jsonify, render_template, request, Response,
                   send_file)
from io import BytesIO

from .reports import (generate_html_report, generate_json_report,
                      generate_pdf_report, generate_txt_report)
from .scanner import ScanError, scan_url
from .scanner.validator import validate_url

bp = Blueprint("main", __name__)

RATE_LIMIT_WINDOW = 60
RATE_LIMIT_SCANS = 10
RATE_LIMIT_PAGES = 30
_hits = defaultdict(deque)


def _rate_limited(key, limit):
    now = time.time()
    window = _hits[key]
    while window and window[0] <= now - RATE_LIMIT_WINDOW:
        window.popleft()
    if len(window) >= limit:
        return True
    window.append(now)
    return False


def _client_ip():
    # Only trust X-Forwarded-For when behind a proxy you control; here we
    # use the direct peer address to avoid spoofing.
    return request.remote_addr or "unknown"


@bp.route("/")
def index():
    if _rate_limited(f"page:{_client_ip()}", RATE_LIMIT_PAGES):
        return "Too many requests — please wait a minute.", 429
    return render_template("index.html")


@bp.route("/health")
def health():
    return jsonify({"status": "ok", "tool": "dark-http-headers-scanner", "version": "4.0.4"})


@bp.route("/api/scan", methods=["POST"])
def api_scan():
    if _rate_limited(f"scan:{_client_ip()}", RATE_LIMIT_SCANS):
        return jsonify({"error": "Rate limit exceeded: max 10 scans per minute per IP. Please wait."}), 429
    data = request.get_json(silent=True) or {}
    url = (data.get("url") or request.form.get("url") or "").strip()
    if not url:
        return jsonify({"error": "URL is required."}), 400
    if len(url) > 2048:
        return jsonify({"error": "URL is too long."}), 400
    ok, err, _ = validate_url(url)
    if not ok:
        return jsonify({"error": err}), 400
    try:
        result = scan_url(url)
    except ScanError as exc:
        return jsonify({"error": str(exc)}), 502
    except Exception:  # never leak internals
        return jsonify({"error": "Scan failed due to an unexpected error."}), 500
    return jsonify(result)


def _scan_for_report(fmt):
    url = (request.args.get("url") or "").strip()
    if not url:
        return None, jsonify({"error": "Add ?url=https://example.com to the link."}), 400
    ok, err, _ = validate_url(url)
    if not ok:
        return None, jsonify({"error": err}), 400
    try:
        return scan_url(url), None, None
    except ScanError as exc:
        return None, jsonify({"error": str(exc)}), 502


@bp.route("/report/<fmt>")
def report(fmt):
    fmt = fmt.lower()
    if fmt not in ("html", "json", "txt", "pdf"):
        return jsonify({"error": "Format must be html, json, txt or pdf."}), 400
    if _rate_limited(f"scan:{_client_ip()}", RATE_LIMIT_SCANS):
        return jsonify({"error": "Rate limit exceeded: max 10 scans per minute per IP."}), 429
    result, err_resp, status = _scan_for_report(fmt)
    if err_resp is not None:
        return err_resp, status
    if fmt == "json":
        return Response(generate_json_report(result), mimetype="application/json",
                        headers={"Content-Disposition": "attachment; filename=headers-report.json"})
    if fmt == "txt":
        return Response(generate_txt_report(result), mimetype="text/plain",
                        headers={"Content-Disposition": "attachment; filename=headers-report.txt"})
    if fmt == "html":
        return Response(generate_html_report(result), mimetype="text/html",
                        headers={"Content-Disposition": "attachment; filename=headers-report.html"})
    pdf = generate_pdf_report(result)
    return send_file(BytesIO(pdf), mimetype="application/pdf",
                     as_attachment=True, download_name="headers-report.pdf")


@bp.app_errorhandler(404)
def not_found(_e):
    return jsonify({"error": "Not found."}), 404


@bp.app_errorhandler(405)
def method_not_allowed(_e):
    return jsonify({"error": "Method not allowed."}), 405
