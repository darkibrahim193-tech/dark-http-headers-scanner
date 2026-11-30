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
