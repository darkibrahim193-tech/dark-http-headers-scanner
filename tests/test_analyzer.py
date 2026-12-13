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
    # Phase 03: not applicable on HTTP — observation, not an issue.
    assert r["issues"] == []
    assert any("not applicable" in o for o in r["security_observations"])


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


# ----------------------------------------------------------------------
# Phase 03 — standards-aware analyzer tests.
# ----------------------------------------------------------------------
import json

import pytest

from app.scanner.analyzer import (
    analyse_additional_headers,
    analyse_info_headers,
    parse_csp,
)

CSP = "Content-Security-Policy"
HSTS = "Strict-Transport-Security"


def one(headers, name, is_https=True):
    return analyse_headers(headers, is_https=is_https)[name]


# CSP structural parsing
def test_csp_parse_directives():
    directives, dup, invalid = parse_csp(
        "Default-Src 'self'; SCRIPT-SRC 'self' https://cdn.example.com; "
        "object-src 'none'")
    assert directives["default-src"] == ["'self'"]
    assert directives["script-src"][1] == "https://cdn.example.com"
    assert dup == [] and invalid == []


def test_csp_duplicate_directive_first_wins():
    r = one({CSP: "script-src 'self'; script-src 'unsafe-inline'; "
                  "object-src 'none'; base-uri 'self'; "
                  "frame-ancestors 'self'"}, CSP)
    assert r["detected_directives"]["script-src"] == ["'self'"]
    assert any("Duplicate directive 'script-src'" in i for i in r["issues"])
    assert not any("allows inline scripts" in i for i in r["issues"])


def test_csp_invalid_and_unknown_directive():
    r = one({CSP: "default-src 'self'; object-src 'none'; "
                  "base-uri 'self'; frame-ancestors 'self'; "
                  "made-up-directive x"}, CSP)
    assert "made-up-directive" in r["invalid_directives"]
    assert any("Unknown or malformed" in o
               for o in r["security_observations"])


def test_csp_nonce_unsafe_inline_not_false_positive():
    r = one({CSP: "default-src 'self'; "
                  "script-src 'nonce-abc123' 'unsafe-inline'; "
                  "object-src 'none'; base-uri 'self'; "
                  "frame-ancestors 'self'"}, CSP)
    assert r["status"] == "good", r
    assert any("ignore 'unsafe-inline'" in o
               for o in r["security_observations"])


def test_csp_hash_unsafe_inline_not_false_positive():
    r = one({CSP: "script-src 'sha256-abcDEF123+/=' 'unsafe-inline'; "
                  "object-src 'none'; base-uri 'self'; "
                  "frame-ancestors 'self'"}, CSP)
    assert not any("allows inline scripts" in i for i in r["issues"])


def test_csp_style_unsafe_inline_lower_risk():
    r = one({CSP: "default-src 'self'; style-src 'unsafe-inline'; "
                  "object-src 'none'; base-uri 'self'; "
                  "frame-ancestors 'self'"}, CSP)
    assert r["status"] == "warning"
    assert r["risk"] == "low"
    assert any("style sources" in i for i in r["issues"])


def test_csp_report_only_is_not_enforced():
    r = one({"Content-Security-Policy-Report-Only": "default-src 'self'"},
            CSP)
    assert r["status"] == "missing"
    assert any("NOT enforced" in o for o in r["security_observations"])


def test_csp_multiple_headers_intersection():
    r = one({CSP: ["default-src 'self'; object-src 'none'; "
                   "base-uri 'self'; frame-ancestors 'self'",
                   "script-src 'unsafe-eval'"]}, CSP)
    assert r["status"] == "warning"
    assert any("Policy 2" in i and "unsafe-eval" in i for i in r["issues"])
    assert any("intersection" in o for o in r["security_observations"])


@pytest.mark.parametrize("policy,fragment", [
    ("script-src https:; object-src 'none'; base-uri 'self'; "
     "frame-ancestors 'self'", "Scheme source"),
    ("script-src data:; object-src 'none'; base-uri 'self'; "
     "frame-ancestors 'self'", "data:"),
    ("script-src *.example.com; object-src 'none'; base-uri 'self'; "
     "frame-ancestors 'self'", "Wildcard subdomain"),
    ("default-src 'self'; object-src *; base-uri 'self'; "
     "frame-ancestors 'self'", "Wildcard '*' in object-src"),
    ("default-src 'self'; object-src 'none'; base-uri *; "
     "frame-ancestors 'self'", "Wildcard '*' in base-uri"),
    ("default-src 'self'; object-src 'none'; base-uri 'self'; "
     "frame-ancestors *", "Wildcard '*' in frame-ancestors"),
    ("default-src 'self'", "base-uri"),
])
def test_csp_weak_policies(policy, fragment):
    r = one({CSP: policy}, CSP)
    assert r["status"] == "warning"
    assert any(fragment in i for i in r["issues"]), r["issues"]


def test_csp_empty_value_bad():
    assert one({CSP: ""}, CSP)["status"] == "bad"
    assert one({CSP: "   "}, CSP)["status"] == "bad"


def test_csp_result_structure_json_serializable():
    r = one({CSP: GOOD[CSP]}, CSP)
    for field in ("status", "value", "issues", "recommendation", "risk",
                  "detected_directives", "invalid_directives",
                  "security_observations", "policy_strength",
                  "analysis_notes"):
        assert field in r
    json.dumps(r)
    assert r["policy_strength"] == "strong"


# HSTS
def test_hsts_preload_not_required():
    r = one({HSTS: "max-age=31536000; includeSubDomains"}, HSTS)
    assert r["status"] == "good", r
    assert any("preload is optional" in o
               for o in r["security_observations"])


def test_hsts_valid_without_include_subdomains():
    r = one({HSTS: "max-age=31536000"}, HSTS)
    assert r["status"] == "good"
    assert any("includeSubDomains is not set" in o
               for o in r["security_observations"])


@pytest.mark.parametrize("value", [
    "max-age=abc", "max-age=-100", "max-age=", "includeSubDomains",
    "max-age=31536000; max-age=0",
])
def test_hsts_invalid_values(value):
    r = one({HSTS: value}, HSTS)
    assert r["status"] in ("warning", "bad")
    assert r["issues"]


def test_hsts_duplicate_directive():
    r = one({HSTS: "max-age=31536000; max-age=0; includeSubDomains"}, HSTS)
    assert any("Duplicate HSTS directive" in i for i in r["issues"])
    assert r["detected_directives"]["max-age"] == ["31536000"]


def test_hsts_on_http_not_penalized():
    r = one({HSTS: "max-age=31536000"}, HSTS, is_https=False)
    assert r["status"] == "n/a"
    assert r["issues"] == []
    assert r["risk"] == "none"


# XFO / XCTO
def test_xfo_covered_by_csp_frame_ancestors():
    res = analyse_headers(
        {CSP: "default-src 'self'; frame-ancestors 'none'"},
        is_https=True)
    r = res["X-Frame-Options"]
    assert r["status"] == "good"
    assert any("frame-ancestors" in o for o in r["security_observations"])


@pytest.mark.parametrize("value,status", [
    ("", "bad"), ("DENY, SAMEORIGIN", "bad"), ("ALLOWALL", "bad"),
    ("ALLOW-FROM https://example.com", "warning"),
    ("SAMEORIGIN", "good"),
])
def test_xfo_values(value, status):
    assert one({"X-Frame-Options": value},
               "X-Frame-Options")["status"] == status


def test_xfo_duplicate_conflicting_headers():
    r = one({"X-Frame-Options": ["DENY", "SAMEORIGIN"]},
            "X-Frame-Options")
    assert r["status"] == "bad"


@pytest.mark.parametrize("value,status", [
    ("", "bad"), ("sniff", "bad"), ("nosniff, nosniff", "good"),
    ("NOSNIFF", "good"), ("nosniff, sniff", "bad"),
])
def test_xcto_values(value, status):
    assert one({"X-Content-Type-Options": value},
               "X-Content-Type-Options")["status"] == status


# Referrer-Policy: last recognised token wins
def test_referrer_last_token_wins_safe():
    r = one({"Referrer-Policy": "unsafe-url, strict-origin"},
            "Referrer-Policy")
    assert r["status"] == "good", r
    assert any("Effective policy: strict-origin" in o
               for o in r["security_observations"])


def test_referrer_last_token_wins_unsafe():
    r = one({"Referrer-Policy": "no-referrer, unsafe-url"},
            "Referrer-Policy")
    assert r["status"] == "warning"
    assert r["risk"] == "medium"


@pytest.mark.parametrize("token", [
    "no-referrer", "no-referrer-when-downgrade", "origin",
    "origin-when-cross-origin", "same-origin", "strict-origin",
    "strict-origin-when-cross-origin",
])
def test_referrer_valid_tokens(token):
    assert one({"Referrer-Policy": token},
               "Referrer-Policy")["status"] == "good"


def test_referrer_invalid_token():
    r = one({"Referrer-Policy": "bogus-token, strict-origin"},
            "Referrer-Policy")
    assert r["status"] == "warning"
    assert "bogus-token" in r["invalid_directives"]
    r2 = one({"Referrer-Policy": "bogus-only"}, "Referrer-Policy")
    assert r2["status"] == "bad"


# Permissions-Policy structured parsing
def test_permissions_empty_is_bad():
    assert one({"Permissions-Policy": ""},
               "Permissions-Policy")["status"] == "bad"


def test_permissions_structured_good():
    r = one({"Permissions-Policy":
             'camera=(), microphone=(self), geolocation=(), '
             'payment=(self "https://pay.example.com"), '
             'fullscreen=(self)'},
            "Permissions-Policy")
    assert r["status"] == "good", r
    assert r["detected_directives"]["camera"] == []
    assert r["detected_directives"]["microphone"] == ["self"]


def test_permissions_sensitive_wildcard_warning():
    r = one({"Permissions-Policy": "camera=*, geolocation=()"},
            "Permissions-Policy")
    assert r["status"] == "warning"
    assert any("camera" in i and "every origin" in i for i in r["issues"])


@pytest.mark.parametrize("value", [
    "camera", "camera=(", "camera=() microphone=()",
    "=()", "camera=(), camera=()",
])
def test_permissions_malformed(value):
    r = one({"Permissions-Policy": value}, "Permissions-Policy")
    assert r["status"] in ("warning", "bad")
    assert r["issues"]


def test_permissions_omitted_is_observation_not_issue():
    r = one({"Permissions-Policy": "fullscreen=(self)"},
            "Permissions-Policy")
    assert r["status"] == "good"
    assert any("not mentioned" in o for o in r["security_observations"])


# Cross-origin headers
@pytest.mark.parametrize("header,value,status", [
    ("Cross-Origin-Opener-Policy", "unsafe-none", "warning"),
    ("Cross-Origin-Opener-Policy", "same-origin-allow-popups", "good"),
    ("Cross-Origin-Opener-Policy", "same-origin", "good"),
    ("Cross-Origin-Opener-Policy", "bogus", "bad"),
    ("Cross-Origin-Opener-Policy", 'same-origin; report-to="coop"', "good"),
    ("Cross-Origin-Resource-Policy", "cross-origin", "warning"),
    ("Cross-Origin-Resource-Policy", "same-site", "good"),
    ("Cross-Origin-Resource-Policy", "same-origin", "good"),
    ("Cross-Origin-Resource-Policy", "bogus", "bad"),
    ("Cross-Origin-Embedder-Policy", "unsafe-none", "warning"),
    ("Cross-Origin-Embedder-Policy", "require-corp", "good"),
    ("Cross-Origin-Embedder-Policy", "credentialless", "good"),
    ("Cross-Origin-Embedder-Policy", "bogus", "bad"),
    ("Cross-Origin-Embedder-Policy", "", "bad"),
])
def test_cross_origin_values(header, value, status):
    assert one({header: value}, header)["status"] == status


def test_corp_cross_origin_explained_not_strong():
    r = one({"Cross-Origin-Resource-Policy": "cross-origin"},
            "Cross-Origin-Resource-Policy")
    assert any("not strong protection" in i for i in r["issues"])


def test_coep_credentialless_explained():
    r = one({"Cross-Origin-Embedder-Policy": "credentialless"},
            "Cross-Origin-Embedder-Policy")
    assert any("without credentials" in o
               for o in r["security_observations"])


# Case-insensitivity, empty values, multiple values
def test_case_insensitive_and_pairs_input():
    res = analyse_headers(
        [("content-security-policy", GOOD[CSP]),
         ("X-FRAME-OPTIONS", "DENY"),
         ("x-content-type-options", "nosniff")],
        is_https=True)
    assert res[CSP]["status"] == "good"
    assert res["X-Frame-Options"]["status"] == "good"
    assert res["X-Content-Type-Options"]["status"] == "good"


@pytest.mark.parametrize("header", [
    CSP, HSTS, "X-Frame-Options", "X-Content-Type-Options",
    "Referrer-Policy", "Permissions-Policy",
    "Cross-Origin-Opener-Policy", "Cross-Origin-Resource-Policy",
    "Cross-Origin-Embedder-Policy",
])
def test_empty_header_values_are_bad(header):
    assert one({header: ""}, header)["status"] == "bad"


# Information disclosure accuracy
def test_info_disclosure_generic_vs_versioned():
    generic = analyse_info_headers({"Server": "cloudflare"})
    assert generic[0]["severity"] == "info"
    assert generic[0]["version_disclosed"] is False
    versioned = analyse_info_headers(
        [("server", "Apache/2.4.49 (Unix)"),
         ("X-Powered-By", "PHP/7.4.3"),
         ("X-Generator", "")])
    assert len(versioned) == 2
    assert all(d["severity"] == "low" for d in versioned)
    assert all(d["version_disclosed"] for d in versioned)


# Additional unscored analysis: cookies / CORS / cache
def test_cookie_attributes_multiple_preserved():
    result = analyse_additional_headers(
        [("Set-Cookie",
          "session=secretvalue; Path=/; Expires=Wed, 21 Oct 2026 "
          "07:28:00 GMT"),
         ("Set-Cookie",
          "prefs=dark; Secure; HttpOnly; SameSite=Lax")],
        is_https=True)
    cookies = result["cookies"]
    assert [c["name"] for c in cookies] == ["session", "prefs"]
    assert cookies[0]["status"] == "warning"
    assert any("Secure" in i for i in cookies[0]["issues"])
    assert cookies[1]["status"] == "good"
    # Cookie values must never be reported.
    assert "secretvalue" not in json.dumps(result)


def test_cookie_samesite_none_without_secure():
    result = analyse_additional_headers(
        {"Set-Cookie": "a=b; SameSite=None; HttpOnly"}, is_https=True)
    assert any("SameSite=None without Secure" in i
               for i in result["cookies"][0]["issues"])


def test_cors_wildcard_context():
    public = analyse_additional_headers(
        {"Access-Control-Allow-Origin": "*"}, is_https=True)
    assert public["cors"]["status"] == "good"
    assert any("intentionally public" in o
               for o in public["cors"]["observations"])
    credentialed = analyse_additional_headers(
        {"Access-Control-Allow-Origin": "*",
         "Access-Control-Allow-Credentials": "true"}, is_https=True)
    assert credentialed["cors"]["status"] == "warning"
    assert credentialed["cors"]["issues"]


@pytest.mark.parametrize("value,fragment", [
    ("no-store", "no-store"),
    ("private, max-age=0", "private"),
    ("public, max-age=3600", "public"),
    ("max-age=3600", "not mandatory"),
])
def test_cache_control_observations(value, fragment):
    result = analyse_additional_headers(
        {"Cache-Control": value}, is_https=True)
    assert result["cache_control"]["status"] == "good"
    assert any(fragment in o
               for o in result["cache_control"]["observations"])


def test_additional_analysis_does_not_change_nine_headers():
    res = analyse_headers(GOOD, is_https=True)
    assert len(res) == 9
    assert all(r["status"] == "good" for r in res.values())
