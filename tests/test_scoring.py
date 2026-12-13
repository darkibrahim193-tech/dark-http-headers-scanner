"""Tests: scoring engine + grades."""
from app.scanner.analyzer import analyse_headers
from app.scanner.scoring import grade_for, grade_label, score_headers
from .test_analyzer import GOOD


def test_perfect_score_https():
    analysis = analyse_headers(GOOD, is_https=True)
    score, grade, deductions, _ = score_headers(analysis, is_https=True)
    assert score == 100
    assert grade == "A+"
    assert deductions == []
    assert grade_label(grade) == "Excellent"


def test_empty_headers_low_score():
    analysis = analyse_headers({}, is_https=True)
    score, grade, deductions, _ = score_headers(analysis, is_https=True)
    assert score == 0
    assert grade == "F"
    assert len(deductions) == 9


def test_http_penalty_capped():
    analysis = analyse_headers(GOOD, is_https=False)
    score, grade, deductions, breakdown = score_headers(analysis, is_https=False)
    # Phase 04: HSTS n/a excluded/rescaled, plain HTTP capped at 79/C.
    assert score == 79
    assert grade == "C"
    assert breakdown["Strict-Transport-Security"]["status"] == "n/a"


def test_partial_credit_for_warning():
    headers = dict(GOOD)
    headers["X-Frame-Options"] = "ALLOW-FROM https://example.com"  # warning, weight 10 -> half
    analysis = analyse_headers(headers, is_https=True)
    score, grade, _, _ = score_headers(analysis, is_https=True)
    assert score == 95  # 100 - 5
    assert grade == "A+"


def test_grade_boundaries():
    assert grade_for(100) == "A+"
    assert grade_for(95) == "A+"
    assert grade_for(94) == "A"
    assert grade_for(90) == "A"
    assert grade_for(89) == "B"
    assert grade_for(80) == "B"
    assert grade_for(79) == "C"
    assert grade_for(70) == "C"
    assert grade_for(69) == "D"
    assert grade_for(50) == "D"
    assert grade_for(49) == "F"
    assert grade_for(0) == "F"


def test_deductions_explain_losses():
    analysis = analyse_headers({}, is_https=True)
    _, _, deductions, _ = score_headers(analysis, is_https=True)
    for d in deductions:
        assert d["points_lost"] > 0
        assert d["reason"]


# ----------------------------------------------------------------------
# Phase 04 — professional scoring engine tests.
# ----------------------------------------------------------------------
import json

import pytest

from app.scanner.headers import HEADERS
from app.scanner.scoring import (
    HTTP_SCORE_CAP,
    WARNING_CREDIT_FRACTIONS,
    build_findings,
    explain_score,
)


def make_analysis(status="good", risk="none", overrides=None):
    analysis = {}
    for name in HEADERS:
        analysis[name] = {
            "status": status, "value": "x", "issues": [f"{name} issue"],
            "recommendation": "fix it", "risk": risk,
        }
    for name, change in (overrides or {}).items():
        analysis[name].update(change)
    return analysis


# 1/2/3. All good / missing / bad
def test_all_good_missing_bad():
    score, grade, deductions, _ = score_headers(
        make_analysis("good"), is_https=True)
    assert (score, grade, deductions) == (100, "A+", [])
    for status in ("missing", "bad"):
        score, grade, deductions, _ = score_headers(
            make_analysis(status, risk="high"), is_https=True)
        assert score == 0 and grade == "F"
        assert len(deductions) == 9
        assert sum(d["points_lost"] for d in deductions) == 100


def test_weights_total_100_unchanged():
    assert sum(m["weight"] for m in HEADERS.values()) == 100
    assert HEADERS["Content-Security-Policy"]["weight"] == 25
    assert HEADERS["Strict-Transport-Security"]["weight"] == 15


# 4/5/6/7/13. Warning credit by risk, not automatic half
@pytest.mark.parametrize("risk,expected_score", [
    ("low", 94),       # CSP 25 x 0.75 earned, lose 6.25
    ("medium", 88),    # CSP 25 x 0.50 earned, lose 12.5
    ("high", 81),
    ("critical", 75),
])
def test_warning_credit_by_risk(risk, expected_score):
    # Only CSP (weight 25) is warning; everything else good.
    analysis = make_analysis(overrides={
        "Content-Security-Policy": {"status": "warning", "risk": risk},
    })
    score, _grade, deductions, breakdown = score_headers(
        analysis, is_https=True)
    fraction = WARNING_CREDIT_FRACTIONS[risk]
    exact = 75 + 25 * fraction
    assert breakdown["Content-Security-Policy"]["credit_fraction"] == fraction
    assert score == expected_score == int(exact + 0.5)
    assert deductions[0]["points_lost"] == round(25 * (1 - fraction), 2)


def test_minor_warning_loses_less_than_dangerous():
    def score_for(risk):
        analysis = make_analysis(overrides={
            "Content-Security-Policy": {"status": "warning", "risk": risk},
        })
        return score_headers(analysis, is_https=True)[0]

    assert score_for("low") > score_for("medium") > score_for("high") \
        > score_for("critical")


def test_mixed_good_and_warning():
    headers = dict(GOOD)
    headers["Referrer-Policy"] = "unsafe-url"          # warning, medium
    headers["Cross-Origin-Resource-Policy"] = "cross-origin"  # warning, low
    analysis = analyse_headers(headers, is_https=True)
    score, grade, deductions, _ = score_headers(analysis, is_https=True)
    # Referrer 5x0.5=2.5 lost; CORP 5x0.25=1.25 lost -> 96.25 -> 96
    assert score == 96 and grade == "A+"
    assert sum(d["points_lost"] for d in deductions) == 3.75


# 8/9/10/11/12. HSTS n/a, HTTP cap, no duplicate penalty, normalization
def test_hsts_na_http_rescaled_and_capped():
    analysis = analyse_headers(GOOD, is_https=False)
    score, grade, deductions, breakdown = score_headers(
        analysis, is_https=False)
    assert breakdown["Strict-Transport-Security"]["status"] == "n/a"
    assert score == HTTP_SCORE_CAP == 79 and grade == "C"
    # Exactly one transport deduction; HSTS itself deducts nothing.
    https_deductions = [d for d in deductions if d["header"] == "HTTPS"]
    assert len(https_deductions) == 1
    assert https_deductions[0]["points_lost"] == 21
    assert not any(d["header"] == "Strict-Transport-Security"
                   for d in deductions)
    explanation = explain_score(analysis, is_https=False)
    assert explanation["max_applicable_points"] == 85
    assert explanation["header_score"] == 100
    assert explanation["transport_adjustment"] == 21


def test_http_no_duplicate_penalty_when_already_low():
    analysis = analyse_headers({}, is_https=False)
    score, grade, deductions, _ = score_headers(analysis, is_https=False)
    assert score == 0 and grade == "F"
    # No transport deduction on top of missing headers; HSTS excluded.
    assert not any(d["header"] in ("HTTPS", "Strict-Transport-Security")
                   for d in deductions)
    assert sum(d["points_lost"] for d in deductions) == 100


def test_hsts_applicable_on_https():
    analysis = make_analysis(overrides={
        "Strict-Transport-Security": {"status": "missing", "risk": "high"},
    })
    score, _g, deductions, _b = score_headers(analysis, is_https=True)
    assert score == 85
    assert deductions[0]["header"] == "Strict-Transport-Security"
    assert deductions[0]["points_lost"] == 15


def test_http_never_excellent():
    for overrides in ({}, {"Referrer-Policy": {"status": "missing",
                                               "risk": "low"}}):
        analysis = make_analysis(overrides=overrides)
        analysis["Strict-Transport-Security"] = {
            "status": "n/a", "value": None, "issues": [],
            "recommendation": "", "risk": "none",
        }
        score, grade, _d, _b = score_headers(analysis, is_https=False)
        assert score <= 79 and grade in ("C", "D", "F")


# 14/15. Bounds
@pytest.mark.parametrize("status,risk,is_https", [
    ("good", "none", True), ("good", "none", False),
    ("missing", "critical", True), ("bad", "critical", False),
    ("warning", "critical", True), ("warning", "low", False),
])
def test_score_bounds(status, risk, is_https):
    score, _g, _d, _b = score_headers(
        make_analysis(status, risk=risk), is_https=is_https)
    assert 0 <= score <= 100


# 16-20. Grade boundaries (both sides)
@pytest.mark.parametrize("score,grade", [
    (95, "A+"), (94, "A"), (90, "A"), (89, "B"), (80, "B"),
    (79, "C"), (70, "C"), (69, "D"), (50, "D"), (49, "F"),
])
def test_grade_boundary_pairs(score, grade):
    assert grade_for(score) == grade


def test_grade_labels_not_misleading():
    for grade in ("A+", "A", "B", "C", "D", "F"):
        label = grade_label(grade).lower()
        assert "secure" not in label and "safe" not in label


# 21/22/23/24. Findings: ordering, dedupe, generic server, status-aware
def test_findings_severity_ordering_and_categories():
    analysis = make_analysis(overrides={
        "Content-Security-Policy": {"status": "missing", "risk": "high"},
        "Referrer-Policy": {"status": "warning", "risk": "low"},
        "X-Frame-Options": {"status": "bad", "risk": "medium"},
    })
    findings = build_findings(analysis, True, 200, None)
    severities = [f["severity"] for f in findings]
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    assert severities == sorted(severities, key=lambda s: order[s])
    by_header = {f["header"]: f for f in findings}
    assert by_header["Content-Security-Policy"]["category"] == \
        "potential_weakness"
    assert by_header["X-Frame-Options"]["category"] == \
        "confirmed_misconfiguration"
    keys = [(f["header"], f["title"]) for f in findings]
    assert len(keys) == len(set(keys))  # no duplicates


def test_findings_generic_server_is_info():
    findings = build_findings(make_analysis(), True, 200,
                              "Server: cloudflare")
    server = [f for f in findings if f["header"] == "Server"]
    assert len(server) == 1
    assert server[0]["severity"] == "info"
    assert "not a confirmed" in server[0]["details"]


def test_findings_versioned_server_is_low():
    findings = build_findings(make_analysis(), True, 200,
                              "Server: Apache/2.4.49")
    server = [f for f in findings if f["header"] == "Server"][0]
    assert server["severity"] == "low"


def test_findings_status_aware():
    ok = build_findings(make_analysis(), True, 200, None)
    assert not any(f["header"] == "HTTP Status" for f in ok)
    not_found = build_findings(make_analysis(), True, 404, None)
    status_findings = [f for f in not_found
                       if f["header"] == "HTTP Status"]
    assert len(status_findings) == 1
    assert status_findings[0]["severity"] == "info"
    assert "404" in status_findings[0]["title"]


def test_findings_http_single_transport_finding():
    findings = build_findings(make_analysis(), False, 200, None)
    https = [f for f in findings if f["header"] == "HTTPS"]
    assert len(https) == 1


# 25/26/27/28. Reconciliation, JSON, determinism, compatibility
@pytest.mark.parametrize("headers,is_https", [
    (GOOD, True), (GOOD, False), ({}, True), ({}, False),
    ({"Content-Security-Policy": "default-src *"}, True),
    ({"X-Frame-Options": "DENY"}, False),
])
def test_breakdown_reconciliation(headers, is_https):
    analysis = analyse_headers(headers, is_https=is_https)
    score, grade, deductions, breakdown = score_headers(
        analysis, is_https=is_https)
    explanation = explain_score(analysis, is_https=is_https)
    # Deductions + final score reconcile to 100 within rounding.
    total = sum(d["points_lost"] for d in deductions) + score
    assert abs(total - 100) <= 0.51, (total, deductions, score)
    assert explanation["final_score"] == score
    assert explanation["grade"] == grade
    earned = sum(b["earned"] for b in breakdown.values()
                 if b["status"] != "n/a")
    assert earned == pytest.approx(explanation["earned_points"])
    json.dumps({"score": score, "grade": grade,
                "deductions": deductions, "breakdown": breakdown,
                "explanation": explanation})


def test_deterministic_repeated_scoring():
    analysis = analyse_headers(
        {"Content-Security-Policy": "default-src * 'unsafe-inline'"},
        is_https=True)
    results = [score_headers(analysis, is_https=True) for _ in range(5)]
    assert all(r == results[0] for r in results)


def test_backward_compatible_signature_and_fields():
    analysis = analyse_headers(GOOD, is_https=True)
    score, grade, deductions, breakdown = score_headers(
        analysis, is_https=True)
    assert isinstance(score, int) and isinstance(grade, str)
    for entry in breakdown.values():
        for field in ("weight", "earned", "status"):
            assert field in entry
    analysis = analyse_headers({}, is_https=True)
    _s, _g, deductions, _b = score_headers(analysis, is_https=True)
    for d in deductions:
        for field in ("header", "points_lost", "reason"):
            assert field in d


def test_cookie_cors_cache_do_not_affect_score():
    plain = analyse_headers(GOOD, is_https=True)
    with_extra = analyse_headers(
        dict(GOOD, **{
            "Set-Cookie": "a=b",
            "Access-Control-Allow-Origin": "*",
            "Cache-Control": "public",
        }), is_https=True)
    assert score_headers(plain, True)[0] == \
        score_headers(with_extra, True)[0] == 100
