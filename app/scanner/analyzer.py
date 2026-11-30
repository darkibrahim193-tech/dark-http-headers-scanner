"""Per-header configuration analysis.

DARK HTTP SECURITY HEADERS SCANNER v4.0.4 — DARK IBRAHIM

Each analyse_* function returns a dict:
  status: "good" | "warning" | "missing" | "bad"
  value: raw header value (or None)
  issues: list of human-readable problems found
  recommendation: what to set instead
  risk: "none" | "low" | "medium" | "high" | "critical"
"""

import re

from .headers import HEADERS

UNSAFE_CSP_TOKENS = ("'unsafe-inline'", "'unsafe-eval'", "*", "data:", "http:")


def _result(status, value, issues, recommendation, risk):
    return {
        "status": status,
        "value": value,
        "issues": issues,
        "recommendation": recommendation,
        "risk": risk,
    }


def analyse_csp(value):
    rec = "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'"
    if value is None:
        return _result("missing", None,
                       ["Content-Security-Policy header is missing — the site has no XSS / injection policy."],
                       rec, "high")
    low = value.lower()
    issues = []
    if "'unsafe-inline'" in low:
        issues.append("'unsafe-inline' allows inline scripts — largely defeats CSP against XSS.")
    if "'unsafe-eval'" in low:
        issues.append("'unsafe-eval' allows eval() — dangerous code-execution primitive.")
    if re.search(r"(^|[\s;])\*([\s;]|$)", low):
        issues.append("Wildcard '*' source allows content from any origin.")
    if "default-src" not in low and "script-src" not in low:
        issues.append("No default-src or script-src directive — policy is incomplete.")
    if "object-src" not in low:
        issues.append("No object-src directive — plugins/objects are not restricted.")
    if "frame-ancestors" not in low:
        issues.append("No frame-ancestors directive — clickjacking protection relies on X-Frame-Options only.")
    if issues:
        risk = "high" if ("'unsafe-inline'" in low or "'unsafe-eval'" in low) else "medium"
        return _result("warning", value, issues, rec, risk)
    return _result("good", value, [], rec, "none")


def analyse_hsts(value, is_https):
    rec = "max-age=31536000; includeSubDomains; preload"
    if not is_https:
        return _result("n/a", None,
                       ["Site is served over plain HTTP — HSTS cannot apply. Enable HTTPS first."],
                       "Enable HTTPS, then set: " + rec, "high")
    if value is None:
        return _result("missing", None,
                       ["Strict-Transport-Security header is missing — browsers can be downgraded to HTTP."],
                       rec, "high")
    issues = []
    m = re.search(r"max-age\s*=\s*(\d+)", value, re.I)
    if not m:
        issues.append("No max-age directive — HSTS duration is undefined.")
        age = 0
    else:
        age = int(m.group(1))
        if age < 31536000:
            issues.append(f"max-age={age} is short (under 1 year). Use at least 31536000.")
        if age == 0:
            issues.append("max-age=0 disables HSTS entirely.")
    if "includesubdomains" not in value.lower().replace(" ", ""):
        issues.append("includeSubDomains is missing — subdomains are not protected.")
    if "preload" not in value.lower():
        issues.append("preload is missing — the site is not in the HSTS preload list (optional but recommended).")
    if issues:
        risk = "high" if age == 0 else "medium"
        return _result("warning", value, issues, rec, risk)
    return _result("good", value, [], rec, "none")


def analyse_xfo(value):
    rec = "DENY"
    if value is None:
        return _result("missing", None,
                       ["X-Frame-Options header is missing — the page can be framed (clickjacking risk). "
                        "Note: a CSP frame-ancestors directive can cover this instead."],
                       rec, "medium")
    v = value.strip().upper()
    if v in ("DENY", "SAMEORIGIN"):
        return _result("good", value, [], rec, "none")
    if v.startswith("ALLOW-FROM"):
        return _result("warning", value,
                       ["ALLOW-FROM is obsolete and unsupported in modern browsers. Use DENY or SAMEORIGIN."],
                       rec, "medium")
    return _result("bad", value, [f"Invalid value '{value}' — expected DENY or SAMEORIGIN."], rec, "high")


def analyse_xcto(value):
    rec = "nosniff"
    if value is None:
        return _result("missing", None,
                       ["X-Content-Type-Options header is missing — browsers may MIME-sniff responses."],
                       rec, "medium")
    if value.strip().lower() == "nosniff":
        return _result("good", value, [], rec, "none")
    return _result("bad", value, [f"Invalid value '{value}' — expected 'nosniff'."], rec, "medium")


def analyse_referrer_policy(value):
    rec = "strict-origin-when-cross-origin"
    safe = {"no-referrer", "same-origin", "strict-origin",
            "strict-origin-when-cross-origin", "no-referrer-when-downgrade"}
    if value is None:
        return _result("missing", None,
                       ["Referrer-Policy header is missing — full URLs may leak in the Referer header."],
                       rec, "low")
    vals = [v.strip().lower() for v in value.split(",")]
    if any(v in safe for v in vals):
        return _result("good", value, [], rec, "none")
    if "unsafe-url" in vals or "origin" in vals:
        return _result("warning", value,
                       [f"Value '{value}' leaks more referrer data than necessary."],
                       rec, "medium")
    return _result("warning", value, [f"Unrecognised value '{value}'."], rec, "low")


def analyse_permissions_policy(value):
    rec = "camera=(), microphone=(), geolocation=(), payment=()"
    if value is None:
        return _result("missing", None,
                       ["Permissions-Policy header is missing — powerful browser features are not restricted."],
                       rec, "low")
    low = value.lower()
    disabled = sum(1 for f in ("camera", "microphone", "geolocation") if f + "=()" in low.replace(" ", ""))
    if disabled >= 2 or low.strip() == "":
        return _result("good", value, [], rec, "none")
    return _result("warning", value,
                   ["Permissions-Policy is present but does not disable the most sensitive features (camera, microphone, geolocation)."],
                   rec, "low")


def _single_value_analyser(name, good_values, rec):
    def fn(value):
        if value is None:
            return _result("missing", None,
                           [f"{name} header is missing."],
                           rec, "low")
        if value.strip().lower() in good_values:
            return _result("good", value, [], rec, "none")
        return _result("warning", value,
                       [f"Value '{value}' is not the recommended '{rec}' for {name}."],
                       rec, "low")
    return fn


analyse_coop = _single_value_analyser(
    "Cross-Origin-Opener-Policy", {"same-origin", "same-origin-allow-popups"},
    "same-origin")
analyse_corp = _single_value_analyser(
    "Cross-Origin-Resource-Policy", {"same-origin", "same-site", "cross-origin"},
    "same-origin")
analyse_coep = _single_value_analyser(
    "Cross-Origin-Embedder-Policy", {"require-corp", "credentialless"},
    "require-corp")

ANALYSERS = {
    "Content-Security-Policy": analyse_csp,
    "X-Frame-Options": analyse_xfo,
    "X-Content-Type-Options": analyse_xcto,
    "Referrer-Policy": analyse_referrer_policy,
    "Permissions-Policy": analyse_permissions_policy,
    "Cross-Origin-Opener-Policy": analyse_coop,
    "Cross-Origin-Resource-Policy": analyse_corp,
    "Cross-Origin-Embedder-Policy": analyse_coep,
}


def analyse_headers(headers, is_https):
    """Analyse all 9 headers. `headers` is a case-insensitive mapping."""
    lowered = {k.lower(): v for k, v in headers.items()}
    results = {}
    for name in HEADERS:
        value = lowered.get(name.lower())
        if name == "Strict-Transport-Security":
            results[name] = analyse_hsts(value, is_https)
        else:
            results[name] = ANALYSERS[name](value)
    return results
