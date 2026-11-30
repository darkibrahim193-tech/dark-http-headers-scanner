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
    # All headers good except HSTS n/a + 10pt HTTP penalty
    assert score == 90
    assert grade == "A"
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
