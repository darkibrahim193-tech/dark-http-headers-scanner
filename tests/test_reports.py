"""Tests: report generation (HTML, JSON, TXT, PDF)."""
from app.reports import (generate_html_report, generate_json_report,
                         generate_pdf_report, generate_txt_report)
from app.scanner.analyzer import analyse_headers
from app.scanner.scoring import score_headers
from .test_analyzer import GOOD

import json


def sample_result():
    analysis = analyse_headers(GOOD, is_https=True)
    score, grade, deductions, breakdown = score_headers(analysis, is_https=True)
    return {
        "target_url": "https://example.com",
        "final_url": "https://example.com/",
        "scan_time": "2026-11-30T05:00:00+00:00",
        "status_code": 200,
        "is_https": True,
        "elapsed_ms": 123,
        "redirects": [],
        "redirect_count": 0,
        "server": None,
        "headers": analysis,
        "present_headers": list(analysis),
        "missing_headers": [],
        "misconfigured_headers": [],
        "score": score,
        "grade": grade,
        "grade_label": "Excellent",
        "deductions": deductions,
        "breakdown": breakdown,
        "findings": [],
        "raw_headers": dict(GOOD),
    }


def test_json_report_roundtrip():
    data = json.loads(generate_json_report(sample_result()))
    assert data["target_url"] == "https://example.com"
    assert data["score"] == 100
    assert data["grade"] == "A+"
    assert "Content-Security-Policy" in data["headers"]


def test_txt_report_contents():
    txt = generate_txt_report(sample_result())
    assert "https://example.com" in txt
    assert "100/100" in txt
    assert "Grade A+" in txt
    assert "Content-Security-Policy" in txt


def test_html_report_contents():
    html = generate_html_report(sample_result())
    assert "https://example.com" in html
    assert "100/100" in html
    assert "Grade A+" in html
    assert "Content-Security-Policy" in html
    assert "<table>" in html


def test_pdf_report_valid():
    pdf = generate_pdf_report(sample_result())
    assert pdf[:5] == b"%PDF-"
    assert len(pdf) > 1000


def test_reports_with_missing_headers():
    analysis = analyse_headers({}, is_https=False)
    score, grade, deductions, breakdown = score_headers(analysis, is_https=False)
    result = sample_result()
    result.update({"headers": analysis, "score": score, "grade": grade,
                   "deductions": deductions, "breakdown": breakdown,
                   "missing_headers": list(analysis), "is_https": False})
    txt = generate_txt_report(result)
    assert "Grade F" in txt
    assert "0/100" in txt
    assert generate_pdf_report(result)[:5] == b"%PDF-"


# ----------------------------------------------------------------------
# Phase 06 — professional report generator tests.
# ----------------------------------------------------------------------
import pytest

from app.reports.common import ReportError, safe_filename

EVIL = '<script>alert(1)</script><b>bold</b> & "quoted" \'x\' < >'


def evil_result():
    result = sample_result()
    result["target_url"] = f"https://example.com/?q={EVIL}"
    result["final_url"] = result["target_url"]
    result["server"] = f"Server: {EVIL}"
    result["headers"]["Content-Security-Policy"]["value"] = EVIL
    result["findings"] = [{
        "title": f"Evil {EVIL}", "severity": "high",
        "header": "Content-Security-Policy", "status": "warning",
        "details": EVIL, "recommendation": EVIL,
    }]
    result["tls"] = {
        "available": True, "tested": True, "hostname": "example.com",
        "negotiated_version": "TLS 1.3",
        "cipher_suite": {"name": "TLS_AES_256_GCM_SHA384"},
        "certificate": {
            "subject": f"commonName={EVIL}", "issuer": "commonName=CA",
            "san": ["example.com"], "not_before": "2026-01-01",
            "not_after": "2027-01-01", "days_remaining": 300,
            "hostname_match": True, "chain_verified": True,
            "signature_algorithm": "sha256WithRSAEncryption",
            "public_key_type": "RSA", "public_key_size": 2048,
            "public_key_curve": None,
        },
        "findings": [{
            "finding_id": "tls-certificate-valid",
            "title": "Certificate verified", "severity": "info",
            "description": EVIL, "remediation": "Keep renewal.",
            "evidence": EVIL, "confidence": "high", "category": "tls",
        }],
        "warnings": [],
        "redirect_security": {
            "chain_schemes": ["http", "https"],
            "http_to_https": True, "https_downgrade": False,
            "final_scheme": "https", "hops": [],
        },
    }
    result["redirects"] = [{
        "from": "http://example.com/", "to": "https://example.com/",
        "status": 301, "https_downgrade": False,
    }]
    result["redirect_count"] = 1
    result["warnings"] = [f"warning {EVIL}"]
    return result


def test_html_escapes_untrusted():
    html = generate_html_report(evil_result())
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html
    assert "TLS 1.3" in html
    assert "Executive Summary" in html
    assert "http" in html and "https" in html  # redirect chain
    assert "cdn" not in html.lower()
    assert "<script" not in html.lower()


def test_pdf_escapes_untrusted_and_unicode():
    result = evil_result()
    result["target_url"] = "https://example.com/" + "a" * 500
    result["headers"]["Content-Security-Policy"]["value"] = \
        EVIL + " বাংলা টেক্সট 🔐 " + "x" * 2000
    pdf = generate_pdf_report(result)  # must not crash
    assert pdf[:5] == b"%PDF-"
    assert len(pdf) > 1000


def test_txt_no_ansi_and_unicode():
    result = evil_result()
    result["server"] = "Server: বাংলা 🔐\nsecond line"
    txt = generate_txt_report(result)
    assert "\x1b[" not in txt
    assert "বাংলা" in txt
    assert "TLS / HTTPS ANALYSIS" in txt
    assert "TLS 1.3" in txt
    assert "LIMITATIONS" in txt


def test_json_includes_tls_metadata_limitations():
    data = json.loads(generate_json_report(evil_result()))
    assert data["tls"]["negotiated_version"] == "TLS 1.3"
    assert data["report_metadata"]["tool"].startswith("DARK HTTP")
    assert data["limitations"]
    assert data["score"] == 100  # existing fields preserved


def test_json_sanitizes_non_serializable():
    result = sample_result()
    result["weird"] = object()
    result["pair"] = (1, 2)
    data = json.loads(generate_json_report(result))
    assert isinstance(data["weird"], str)
    assert data["pair"] == [1, 2]


def test_missing_optional_fields_all_formats():
    result = {"target_url": "https://example.com"}
    assert "Not available" in generate_html_report(result)
    assert "Not available" in generate_txt_report(result)
    assert generate_pdf_report(result)[:5] == b"%PDF-"
    data = json.loads(generate_json_report(result))
    assert data["tls"] is None
    assert data["warnings"] == []


def test_invalid_result_structure():
    for generator in (generate_html_report, generate_txt_report,
                      generate_json_report, generate_pdf_report):
        with pytest.raises(ReportError):
            generator("not-a-dict")


def test_report_consistency_across_formats():
    result = evil_result()
    html = generate_html_report(result)
    txt = generate_txt_report(result)
    data = json.loads(generate_json_report(result))
    for rendered in (html, txt):
        assert "100/100" in rendered
        assert "Grade A+" in rendered
        assert "TLS 1.3" in rendered
        assert "2026-11-30T05:00:00+00:00" in rendered
    assert data["score"] == 100 and data["grade"] == "A+"
    assert data["scan_time"] == "2026-11-30T05:00:00+00:00"


@pytest.mark.parametrize("url,expected", [
    ("https://example.com/path", "dark-headers-report-example.com.pdf"),
    ("https://sub.example.co.uk/", "dark-headers-report-sub.example.co.uk.pdf"),
    ("https://example.com/../../etc/passwd",
     "dark-headers-report-example.com.pdf"),
    ("not a url", "dark-headers-report-target.pdf"),
    ("https://exa mple.com/", "dark-headers-report-exa-mple.com.pdf"),
])
def test_safe_filename(url, expected):
    assert safe_filename({"target_url": url}, "pdf") == expected
    assert "/" not in safe_filename({"target_url": url}, "pdf")
    assert ".." not in safe_filename({"target_url": url}, "pdf")
