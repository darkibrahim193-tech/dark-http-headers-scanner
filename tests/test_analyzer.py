"""Tests: per-header analysis (CSP, HSTS, XFO, XCTO, etc.)."""
from app.scanner.analyzer import analyse_headers

GOOD = {
    "Content-Security-Policy": "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cross-Origin-Embedder-Policy": "require-corp",
}


def test_all_good_headers():
    res = analyse_headers(GOOD, is_https=True)
    assert len(res) == 9
    for name, r in res.items():
        assert r["status"] == "good", f"{name} should be good: {r}"


def test_all_missing_headers():
    res = analyse_headers({}, is_https=True)
    for name, r in res.items():
        assert r["status"] == "missing", name
        assert r["recommendation"]


def test_csp_unsafe_inline_flagged():
    res = analyse_headers({"Content-Security-Policy": "default-src *; script-src 'unsafe-inline' 'unsafe-eval'"}, is_https=True)
    r = res["Content-Security-Policy"]
    assert r["status"] == "warning"
    assert r["risk"] == "high"
    assert any("unsafe-inline" in i for i in r["issues"])


def test_csp_wildcard_flagged():
    res = analyse_headers({"Content-Security-Policy": "default-src *"}, is_https=True)
    assert res["Content-Security-Policy"]["status"] == "warning"


def test_hsts_short_max_age_flagged():
    res = analyse_headers({"Strict-Transport-Security": "max-age=86400"}, is_https=True)
    r = res["Strict-Transport-Security"]
    assert r["status"] == "warning"
    assert any("86400" in i for i in r["issues"])


def test_hsts_zero_is_bad():
    res = analyse_headers({"Strict-Transport-Security": "max-age=0"}, is_https=True)
    assert res["Strict-Transport-Security"]["risk"] == "high"


def test_hsts_missing_on_http():
    res = analyse_headers({}, is_https=False)
    r = res["Strict-Transport-Security"]
    assert r["status"] == "n/a"
    assert "HTTPS" in r["issues"][0] or "HTTP" in r["issues"][0]


def test_xfo_deny_and_sameorigin_good():
    for v in ("DENY", "SAMEORIGIN", "deny"):
        res = analyse_headers({"X-Frame-Options": v}, is_https=True)
        assert res["X-Frame-Options"]["status"] == "good", v


def test_xfo_allow_from_obsolete():
    res = analyse_headers({"X-Frame-Options": "ALLOW-FROM https://example.com"}, is_https=True)
    assert res["X-Frame-Options"]["status"] == "warning"


def test_xfo_invalid_value():
    res = analyse_headers({"X-Frame-Options": "SOMETHING"}, is_https=True)
    assert res["X-Frame-Options"]["status"] == "bad"


def test_xcto_nosniff_good_other_bad():
    res = analyse_headers({"X-Content-Type-Options": "nosniff"}, is_https=True)
    assert res["X-Content-Type-Options"]["status"] == "good"
    res = analyse_headers({"X-Content-Type-Options": "sniff"}, is_https=True)
    assert res["X-Content-Type-Options"]["status"] == "bad"


def test_referrer_policy_unsafe_url_flagged():
    res = analyse_headers({"Referrer-Policy": "unsafe-url"}, is_https=True)
    assert res["Referrer-Policy"]["status"] == "warning"


def test_coop_corp_coep():
    res = analyse_headers({"Cross-Origin-Opener-Policy": "same-origin",
                           "Cross-Origin-Resource-Policy": "same-site",
                           "Cross-Origin-Embedder-Policy": "require-corp"}, is_https=True)
    assert res["Cross-Origin-Opener-Policy"]["status"] == "good"
    assert res["Cross-Origin-Resource-Policy"]["status"] == "good"
    assert res["Cross-Origin-Embedder-Policy"]["status"] == "good"
    res = analyse_headers({"Cross-Origin-Opener-Policy": "unsafe-none"}, is_https=True)
    assert res["Cross-Origin-Opener-Policy"]["status"] == "warning"


def test_header_names_case_insensitive():
    res = analyse_headers({"content-security-policy": GOOD["Content-Security-Policy"],
                           "x-frame-options": "DENY"}, is_https=True)
    assert res["Content-Security-Policy"]["status"] == "good"
    assert res["X-Frame-Options"]["status"] == "good"
