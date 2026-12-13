"""Per-header configuration analysis (Phase 03).

DARK HTTP SECURITY HEADERS SCANNER v4.0.4 — DARK IBRAHIM

Standards-aware static analysis of the 9 scored security headers,
plus separate (unscored) information-disclosure and additional
cookie/CORS/cache observations.

Each analyse_* function returns a dict:
  status: "good" | "warning" | "missing" | "bad" | "n/a"
  value: raw header value (or None; multiple values joined with ", ")
  issues: confirmed misconfigurations / potential weaknesses
  recommendation: what to set instead
  risk: "none" | "low" | "medium" | "high" | "critical"
  detected_directives: {directive: [tokens]} actually parsed
  invalid_directives: [directive or token names that were malformed]
  security_observations: context-dependent / informational notes
  policy_strength: "strong" | "moderate" | "weak" | "none" | "not-applicable"
  analysis_notes: how the conclusion was reached

Accuracy rules:
  * A missing header is a configuration finding, not by itself proof
    of an exploitable vulnerability.
  * Context-dependent recommendations are observations, not issues.
  * Static header analysis cannot prove a site is secure.
"""

import re

from .headers import HEADERS, INFO_HEADERS

# Kept for backward compatibility; analysis below is structural.
UNSAFE_CSP_TOKENS = ("'unsafe-inline'", "'unsafe-eval'", "*", "data:", "http:")

_RISK_ORDER = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _values(value):
    """Normalize str | list | tuple | None to a list of raw values."""
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return [str(v) for v in value]
    return [str(value)]


def _joined(value):
    vals = _values(value)
    return ", ".join(vals) if vals else None


def _strength(status, risk):
    if status == "n/a":
        return "not-applicable"
    if status == "good":
        return "strong"
    if status == "warning":
        return "moderate" if _RISK_ORDER.get(risk, 0) <= 2 else "weak"
    return "none"


def _result(status, value, issues, recommendation, risk,
            detected=None, invalid=None, observations=None, notes=None):
    return {
        "status": status,
        "value": _joined(value),
        "issues": issues,
        "recommendation": recommendation,
        "risk": risk,
        "detected_directives": detected or {},
        "invalid_directives": invalid or [],
        "security_observations": observations or [],
        "policy_strength": _strength(status, risk),
        "analysis_notes": notes or [],
    }


def _max_risk(*risks):
    return max(risks, key=lambda r: _RISK_ORDER.get(r, 0)) if risks else "none"


# ---------------------------------------------------------------- CSP

CSP_DIRECTIVES = {
    "default-src", "script-src", "script-src-elem", "script-src-attr",
    "style-src", "style-src-elem", "style-src-attr", "img-src",
    "connect-src", "font-src", "media-src", "object-src", "frame-src",
    "child-src", "worker-src", "manifest-src", "prefetch-src",
    "base-uri", "form-action", "frame-ancestors", "sandbox",
    "report-uri", "report-to", "upgrade-insecure-requests",
    "block-all-mixed-content", "require-trusted-types-for",
    "trusted-types", "navigate-to",
}
_FETCH_DIRECTIVES = {
    "default-src", "script-src", "script-src-elem", "style-src",
    "style-src-elem", "img-src", "connect-src", "font-src", "media-src",
    "object-src", "frame-src", "child-src", "worker-src", "manifest-src",
}
_DIRECTIVE_NAME_RE = re.compile(r"^[a-z][a-z0-9-]*$")
_NONCE_HASH_RE = re.compile(
    r"^'(nonce-[A-Za-z0-9+/=_-]+|sha(256|384|512)-[A-Za-z0-9+/=_-]+)'$"
)


def parse_csp(value):
    """Parse one CSP policy structurally.

    Returns (directives, duplicates, invalid) where directives maps
    lower-case directive name -> token list (first occurrence wins,
    per CSP spec; later duplicates are ignored by browsers).
    """
    directives = {}
    duplicates = []
    invalid = []
    for part in str(value).split(";"):
        part = part.strip()
        if not part:
            continue
        tokens = part.split()
        name = tokens[0].lower()
        if not _DIRECTIVE_NAME_RE.match(name):
            invalid.append(tokens[0])
            continue
        if name in directives:
            duplicates.append(name)
            continue
        directives[name] = tokens[1:]
        if name not in CSP_DIRECTIVES:
            invalid.append(name)
    return directives, duplicates, invalid


def _effective(directives, name):
    """Effective source list with default-src fallback (fetch directives)."""
    if name in directives:
        return directives[name]
    if name in _FETCH_DIRECTIVES and "default-src" in directives:
        return directives["default-src"]
    return None


def _analyse_one_csp(directives):
    issues, observations, risks = [], [], []

    def issue(text, risk):
        issues.append(text)
        risks.append(risk)

    script = _effective(directives, "script-src")
    style = _effective(directives, "style-src")
    if script is None:
        issue("No script-src or default-src directive — scripts are "
              "not restricted by this policy.", "high")
        script = []
    lowered = [t.lower() for t in script]
    has_nonce_hash = any(_NONCE_HASH_RE.match(t) for t in lowered)
    if "'unsafe-inline'" in lowered:
        if has_nonce_hash:
            observations.append(
                "'unsafe-inline' is present with a nonce/hash source; "
                "modern browsers ignore 'unsafe-inline' in that case.")
        elif "'strict-dynamic'" in lowered:
            observations.append(
                "'unsafe-inline' is present with 'strict-dynamic'; "
                "modern browsers ignore 'unsafe-inline' in that case.")
        else:
            issue("'unsafe-inline' in script sources allows inline "
                  "scripts — largely defeats CSP against XSS.", "high")
    if "'unsafe-eval'" in lowered:
        issue("'unsafe-eval' in script sources allows eval() and "
              "similar code-execution primitives.", "high")
    if style is not None:
        style_lowered = [t.lower() for t in style]
        if "'unsafe-inline'" in style_lowered and not any(
                _NONCE_HASH_RE.match(t) for t in style_lowered):
            issue("'unsafe-inline' in style sources allows inline "
                  "styles (lower impact than inline scripts, but "
                  "weakens injection defence).", "low")

    # Broad / insecure sources in the directives that matter most.
    for name in ("default-src", "script-src", "object-src", "base-uri",
                 "frame-ancestors", "form-action", "connect-src"):
        tokens = directives.get(name)
        if tokens is None:
            continue
        for token in tokens:
            low = token.lower()
            if token == "*":
                issue(f"Wildcard '*' in {name} allows any origin.",
                      "high" if name in ("script-src", "default-src",
                                         "object-src") else "medium")
            elif low in ("http:", "https:") and name in (
                    "script-src", "default-src", "object-src"):
                issue(f"Scheme source '{low}' in {name} allows scripts/"
                      "objects from any host over that scheme.", "high")
            elif low == "data:" and name in ("script-src", "default-src",
                                             "object-src"):
                issue(f"'data:' in {name} allows data-URL content in a "
                      "sensitive context.", "medium")
            elif low == "http:":
                issue(f"Insecure 'http:' source in {name}.", "medium")
            elif low.startswith("*.") and name in ("script-src",
                                                   "default-src"):
                issue(f"Wildcard subdomain '{token}' in {name} trusts "
                      "every subdomain, including possibly weaker ones.",
                      "medium")

    obj = _effective(directives, "object-src")
    if obj is None:
        issue("No object-src or default-src restriction — plugins/"
              "objects are not restricted.", "medium")
    if "base-uri" not in directives:
        issue("No base-uri directive — an injected <base> tag could "
              "redirect relative URLs.", "medium")
    frame = directives.get("frame-ancestors")
    if frame is None:
        observations.append(
            "No frame-ancestors directive; clickjacking protection "
            "depends on X-Frame-Options.")
    if "form-action" not in directives:
        observations.append(
            "No form-action directive (it has no default-src "
            "fallback); consider restricting form targets if the "
            "site uses forms.")
    if "upgrade-insecure-requests" in directives:
        observations.append("upgrade-insecure-requests is enabled.")
    if "block-all-mixed-content" in directives:
        observations.append(
            "block-all-mixed-content is present (largely superseded "
            "by upgrade-insecure-requests).")
    if "report-uri" in directives:
        observations.append(
            "report-uri is deprecated in favour of report-to; it is "
            "a reporting endpoint, not a protection by itself.")
    if "report-to" in directives:
        observations.append("report-to reporting is configured.")
    return issues, observations, risks


def analyse_csp(value, report_only_value=None):
    rec = ("default-src 'self'; script-src 'self'; object-src 'none'; "
           "base-uri 'self'; frame-ancestors 'self'")
    values = [v for v in _values(value) if v.strip()]
    if not values:
        issues = ["Content-Security-Policy header is missing — the "
                  "site has no enforced XSS / injection policy."]
        observations = []
        if _values(report_only_value):
            observations.append(
                "Content-Security-Policy-Report-Only is present, but "
                "report-only policies are NOT enforced protection.")
        status = "bad" if _values(value) else "missing"
        if status == "bad":
            issues = ["Content-Security-Policy header is present but empty."]
        return _result(status, value, issues, rec, "high",
                       observations=observations)

    all_issues, all_obs, all_risks = [], [], []
    detected, invalid_all = {}, []
    for index, policy in enumerate(values):
        directives, duplicates, invalid = parse_csp(policy)
        for name, tokens in directives.items():
            detected.setdefault(name, tokens)
        prefix = f"Policy {index + 1}: " if len(values) > 1 else ""
        for dup in duplicates:
            all_issues.append(
                f"{prefix}Duplicate directive '{dup}' — browsers use "
                "the first occurrence and ignore the rest.")
            all_risks.append("low")
            invalid_all.append(dup)
        for bad in invalid:
            if bad in CSP_DIRECTIVES:
                continue
            all_obs.append(
                f"{prefix}Unknown or malformed directive '{bad}' "
                "will be ignored by browsers.")
            invalid_all.append(bad)
        issues, observations, risks = _analyse_one_csp(directives)
        all_issues.extend(prefix + i for i in issues)
        all_obs.extend(prefix + o for o in observations)
        all_risks.extend(risks)
    if len(values) > 1:
        all_obs.append(
            "Multiple CSP headers: browsers enforce the intersection "
            "of all policies.")
    if _values(report_only_value):
        all_obs.append(
            "A Report-Only policy is also present; it does not add "
            "enforced protection.")
    if all_issues:
        return _result("warning", value, all_issues, rec,
                       _max_risk(*all_risks), detected=detected,
                       invalid=sorted(set(invalid_all)),
                       observations=all_obs,
                       notes=["Static analysis only; a warning-free CSP "
                              "is not proof the site is XSS-safe."])
    return _result("good", value, [], rec, "none", detected=detected,
                   invalid=sorted(set(invalid_all)), observations=all_obs,
                   notes=["Static analysis only; a warning-free CSP "
                          "is not proof the site is XSS-safe."])


def csp_frame_ancestors_restrictive(value):
    """True if an enforced CSP frame-ancestors restricts framing."""
    for policy in _values(value):
        directives, _d, _i = parse_csp(policy)
        tokens = directives.get("frame-ancestors")
        if tokens and "*" not in tokens:
            return True
    return False


# ---------------------------------------------------------------- HSTS

def analyse_hsts(value, is_https):
    rec = "max-age=31536000; includeSubDomains"
    values = _values(value)
    if not is_https:
        return _result(
            "n/a", value,
            [],
            "Enable HTTPS first; HSTS only applies over HTTPS. "
            "Then set: " + rec,
            "none",
            observations=[
                "HSTS is not applicable to a plain-HTTP response and "
                "is not scored here; the missing-HTTPS finding is "
                "reported separately."],
        )
    if not values or not any(v.strip() for v in values):
        status = "bad" if values else "missing"
        issue = ("Strict-Transport-Security header is present but empty."
                 if values else
                 "Strict-Transport-Security header is missing — "
                 "browsers can be downgraded to HTTP.")
        return _result(status, value, [issue], rec, "high")

    # Browsers process the first HSTS header; duplicates are noted.
    raw = values[0]
    issues, observations, invalid, detected = [], [], [], {}
    seen = {}
    for part in raw.split(";"):
        part = part.strip()
        if not part:
            continue
        if "=" in part:
            name, val = part.split("=", 1)
            name, val = name.strip().lower(), val.strip().strip('"')
        else:
            name, val = part.strip().lower(), None
        if name in seen:
            issues.append(
                f"Duplicate HSTS directive '{name}' — only the first "
                "occurrence is used.")
            invalid.append(name)
            continue
        seen[name] = val
        detected[name] = [val] if val is not None else []
        if name not in ("max-age", "includesubdomains", "preload"):
            observations.append(f"Unknown HSTS directive '{name}' "
                                "will be ignored by browsers.")
            invalid.append(name)

    risk = "none"
    age = None
    if "max-age" not in seen:
        issues.append("No max-age directive — the header is invalid "
                      "and browsers will ignore it.")
        risk = "high"
    else:
        raw_age = seen["max-age"] or ""
        if not re.fullmatch(r"\d+", raw_age):
            issues.append(
                f"max-age value '{raw_age}' is not a valid "
                "non-negative integer; browsers will ignore the header.")
            invalid.append("max-age")
            risk = "high"
        else:
            age = int(raw_age)
            if age == 0:
                issues.append("max-age=0 disables HSTS entirely.")
                risk = "high"
            elif age < 31536000:
                issues.append(
                    f"max-age={age} is short (under 1 year). A long "
                    "max-age (at least 31536000) is recommended once "
                    "HTTPS is stable, so protection persists between "
                    "visits.")
                risk = _max_risk(risk, "medium")
    if "includesubdomains" not in seen:
        observations.append(
            "includeSubDomains is not set; subdomains are not "
            "covered. Add it only when every subdomain supports HTTPS.")
    if "preload" in seen:
        observations.append(
            "preload token present. Preload-list inclusion also "
            "requires includeSubDomains, max-age of at least one "
            "year, HTTPS on the base domain, and manual submission; "
            "readiness is not guaranteed by this header alone.")
    else:
        observations.append(
            "preload is not set; preload is optional and not "
            "required for every website.")
    if len(values) > 1:
        observations.append(
            "Multiple HSTS headers sent; browsers use the first.")
    if issues:
        status = "bad" if risk == "high" and age in (0, None) else "warning"
        return _result(status, value, issues, rec, risk,
                       detected=detected, invalid=sorted(set(invalid)),
                       observations=observations)
    return _result("good", value, [], rec, "none", detected=detected,
                   invalid=sorted(set(invalid)), observations=observations)


# ---------------------------------------------------------------- XFO/XCTO

def analyse_xfo(value, csp_covers_framing=False):
    rec = "DENY"
    values = [v.strip() for v in _values(value)]
    if not values or not any(values):
        if csp_covers_framing:
            return _result(
                "good", value, [], rec, "none",
                observations=[
                    "X-Frame-Options is absent, but an enforced CSP "
                    "frame-ancestors directive restricts framing; "
                    "X-Frame-Options is not the only framing defence."])
        status = "bad" if values else "missing"
        issue = ("X-Frame-Options header is present but empty."
                 if values else
                 "X-Frame-Options header is missing and no CSP "
                 "frame-ancestors covers framing — the page can be "
                 "framed (clickjacking risk).")
        return _result(status, value, [issue], rec, "medium")
    # Combined/duplicate values: split comma-joined duplicates too.
    tokens = []
    for v in values:
        tokens.extend(t.strip().upper() for t in v.split(",") if t.strip())
    unique = sorted(set(tokens))
    if len(unique) > 1:
        return _result(
            "bad", value,
            [f"Conflicting X-Frame-Options values {unique} — "
             "browsers handle duplicates inconsistently. Send one value."],
            rec, "medium", detected={"x-frame-options": tokens})
    token = unique[0]
    if token in ("DENY", "SAMEORIGIN"):
        return _result("good", value, [], rec, "none",
                       detected={"x-frame-options": tokens})
    if token.startswith("ALLOW-FROM"):
        return _result(
            "warning", value,
            ["ALLOW-FROM is obsolete and not reliably supported in "
             "modern browsers. Use DENY/SAMEORIGIN or CSP "
             "frame-ancestors."],
            rec, "medium", detected={"x-frame-options": tokens})
    return _result(
        "bad", value,
        [f"Invalid value '{_joined(value)}' — expected DENY or SAMEORIGIN."],
        rec, "medium", detected={"x-frame-options": tokens},
        invalid=[token.lower()])


def analyse_xcto(value):
    rec = "nosniff"
    values = [v.strip() for v in _values(value)]
    if not values or not any(values):
        status = "bad" if values else "missing"
        issue = ("X-Content-Type-Options header is present but empty."
                 if values else
                 "X-Content-Type-Options header is missing — "
                 "browsers may MIME-sniff responses.")
        return _result(status, value, [issue], rec, "medium")
    tokens = []
    for v in values:
        tokens.extend(t.strip().lower() for t in v.split(",") if t.strip())
    if tokens and all(t == "nosniff" for t in tokens):
        obs = (["Duplicate 'nosniff' values sent; one is enough."]
               if len(tokens) > 1 else [])
        return _result("good", value, [], rec, "none",
                       detected={"x-content-type-options": tokens},
                       observations=obs)
    return _result(
        "bad", value,
        [f"Invalid or conflicting value '{_joined(value)}' — the "
         "only supported value is 'nosniff'."],
        rec, "medium", detected={"x-content-type-options": tokens},
        invalid=tokens)


# ---------------------------------------------------------------- Referrer

REFERRER_TOKENS = {
    "no-referrer", "no-referrer-when-downgrade", "origin",
    "origin-when-cross-origin", "same-origin", "strict-origin",
    "strict-origin-when-cross-origin", "unsafe-url",
}
_REFERRER_NOTES = {
    "no-referrer": "No referrer information is sent.",
    "same-origin": "Full URL same-origin; nothing cross-origin.",
    "strict-origin": "Only the origin, and only over HTTPS.",
    "strict-origin-when-cross-origin":
        "Full URL same-origin, origin only cross-origin over HTTPS, "
        "nothing on downgrade. A balanced recommended default.",
    "no-referrer-when-downgrade":
        "Full URL (including path/query) is sent to HTTPS sites; "
        "nothing on HTTPS-to-HTTP downgrade.",
    "origin-when-cross-origin":
        "Full URL same-origin; origin only cross-origin (including "
        "to HTTP sites).",
    "origin": "Only the origin is sent, including to HTTP sites.",
    "unsafe-url": "Full URL is sent everywhere, including to HTTP "
                  "sites — path/query data can leak.",
}


def analyse_referrer_policy(value):
    rec = "strict-origin-when-cross-origin"
    values = _values(value)
    if not values or not any(v.strip() for v in values):
        status = "bad" if values else "missing"
        issue = ("Referrer-Policy header is present but empty."
                 if values else
                 "Referrer-Policy header is missing — the browser "
                 "default applies and full URLs may leak in the "
                 "Referer header.")
        return _result(status, value, [issue], rec, "low")
    tokens = []
    for v in values:
        tokens.extend(t.strip().lower() for t in v.split(",") if t.strip())
    invalid = [t for t in tokens if t not in REFERRER_TOKENS]
    valid = [t for t in tokens if t in REFERRER_TOKENS]
    issues, observations = [], []
    if invalid:
        issues.append(
            f"Invalid Referrer-Policy token(s) {invalid} will be "
            "ignored by browsers.")
    if not valid:
        return _result("bad", value, issues or
                       ["No valid Referrer-Policy token found."],
                       rec, "low", detected={"referrer-policy": tokens},
                       invalid=invalid)
    # Browser selection: the last recognised token wins.
    effective = valid[-1]
    observations.append(f"Effective policy: {effective}. "
                        + _REFERRER_NOTES[effective])
    if len(valid) > 1:
        observations.append(
            "Multiple tokens sent; browsers use the last recognised "
            "token, earlier tokens are fallbacks for older browsers.")
    risk = "none"
    if effective == "unsafe-url":
        issues.append("Effective policy 'unsafe-url' leaks the full "
                      "URL to every destination.")
        risk = "medium"
    elif effective == "origin":
        observations.append(
            "'origin' is valid but less private than "
            "strict-origin-when-cross-origin on downgrade.")
    if issues:
        return _result("warning", value, issues, rec,
                       _max_risk(risk, "low"),
                       detected={"referrer-policy": tokens},
                       invalid=invalid, observations=observations)
    return _result("good", value, [], rec, "none",
                   detected={"referrer-policy": tokens},
                   invalid=invalid, observations=observations)


# ---------------------------------------------------------------- Permissions

PERMISSIONS_FEATURES = {
    "camera", "microphone", "geolocation", "payment", "usb",
    "fullscreen", "autoplay", "clipboard-read", "clipboard-write",
    "accelerometer", "gyroscope", "magnetometer", "midi", "bluetooth",
    "serial", "hid", "display-capture", "publickey-credentials-get",
    "screen-wake-lock", "xr-spatial-tracking", "idle-detection",
    "picture-in-picture", "encrypted-media", "sync-xhr",
}
_SENSITIVE_FEATURES = {
    "camera", "microphone", "geolocation", "payment", "usb",
    "clipboard-read", "clipboard-write", "bluetooth", "serial", "hid",
    "display-capture",
}


def _split_policy_list(raw):
    """Split on commas that are not inside parentheses or quotes."""
    parts, depth, in_quote, current = [], 0, False, []
    for ch in raw:
        if ch == '"':
            in_quote = not in_quote
        elif not in_quote and ch == "(":
            depth += 1
        elif not in_quote and ch == ")":
            depth -= 1
        if ch == "," and depth == 0 and not in_quote:
            parts.append("".join(current))
            current = []
        else:
            current.append(ch)
    parts.append("".join(current))
    return [p.strip() for p in parts if p.strip()], depth


def analyse_permissions_policy(value):
    rec = "camera=(), microphone=(), geolocation=(), payment=()"
    values = _values(value)
    if not values or not any(v.strip() for v in values):
        status = "bad" if values else "missing"
        issue = ("Permissions-Policy header is present but empty — "
                 "it restricts nothing."
                 if values else
                 "Permissions-Policy header is missing — powerful "
                 "browser features use their default allowlists.")
        return _result(status, value, [issue], rec, "low")
    issues, observations, invalid, detected = [], [], [], {}
    for raw in values:
        parts, depth = _split_policy_list(raw)
        if depth != 0:
            issues.append("Malformed Permissions-Policy: unbalanced "
                          "parentheses.")
            invalid.append(raw)
            continue
        for part in parts:
            if "=" not in part:
                issues.append(
                    f"Malformed Permissions-Policy directive '{part}' "
                    "(expected feature=allowlist).")
                invalid.append(part)
                continue
            feature, allowlist = part.split("=", 1)
            feature = feature.strip().lower()
            allowlist = allowlist.strip()
            if not re.fullmatch(r"[a-z][a-z0-9-]*", feature):
                issues.append(
                    f"Malformed Permissions-Policy feature '{feature}'.")
                invalid.append(feature)
                continue
            if feature in detected:
                issues.append(
                    f"Duplicate Permissions-Policy feature '{feature}'.")
                invalid.append(feature)
                continue
            if allowlist == "*":
                entries = ["*"]
            elif allowlist.startswith("(") and allowlist.endswith(")"):
                entries = allowlist[1:-1].split()
            elif allowlist in ("self", "src", "none", "'self'", "'none'"):
                entries = [allowlist]
            else:
                issues.append(
                    f"Malformed allowlist for '{feature}': "
                    f"'{allowlist}'.")
                invalid.append(feature)
                continue
            if any(not re.fullmatch(
                    r"(\*|self|src|none|'self'|'none'|\"https?://[^\"]+\")",
                    entry) for entry in entries):
                issues.append(
                    f"Malformed allowlist for '{feature}': "
                    f"'{allowlist}'.")
                invalid.append(feature)
                continue
            detected[feature] = entries
            if feature not in PERMISSIONS_FEATURES:
                observations.append(
                    f"Unknown feature '{feature}' will be ignored "
                    "by browsers that do not support it.")
            if entries == ["*"] and feature in _SENSITIVE_FEATURES:
                issues.append(
                    f"Sensitive feature '{feature}' is allowed for "
                    "every origin (*).")
            elif entries == ["*"]:
                observations.append(
                    f"Feature '{feature}' is allowed for every "
                    "origin (*); confirm this is intended.")
            elif not entries:
                observations.append(f"'{feature}' is explicitly denied.")
            else:
                observations.append(
                    f"'{feature}' is restricted to {entries}.")
    omitted = sorted(_SENSITIVE_FEATURES - set(detected))
    if omitted:
        observations.append(
            "Sensitive features not mentioned (browser defaults "
            f"apply, usually same-origin): {', '.join(omitted)}. "
            "Not every site needs to disable every capability.")
    if issues:
        malformed = any("Malformed" in i or "Duplicate" in i
                        for i in issues)
        return _result("bad" if malformed and not detected else "warning",
                       value, issues, rec, "low", detected=detected,
                       invalid=sorted(set(invalid)),
                       observations=observations)
    return _result("good", value, [], rec, "none", detected=detected,
                   invalid=sorted(set(invalid)),
                   observations=observations)


# ---------------------------------------------------------------- Cross-origin

def _cross_origin(name, value, semantics, rec):
    """semantics: {token: (status, risk, explanation)}"""
    values = [v.strip() for v in _values(value)]
    if not values or not any(values):
        status = "bad" if values else "missing"
        issue = (f"{name} header is present but empty."
                 if values else f"{name} header is missing.")
        return _result(status, value, [issue], rec, "low",
                       observations=[
                           "Cross-origin isolation is not required "
                           "for every application; this is a "
                           "context-dependent recommendation."])
    tokens = []
    for v in values:
        # Value may carry parameters, e.g. same-origin; report-to="x"
        tokens.append(v.split(";")[0].strip().lower())
    unique = sorted(set(tokens))
    if len(unique) > 1:
        return _result(
            "bad", value,
            [f"Conflicting {name} values {unique}. Send one value."],
            rec, "low", detected={name.lower(): tokens})
    token = unique[0]
    if token not in semantics:
        return _result(
            "bad", value,
            [f"Invalid {name} value '{_joined(value)}'. Valid "
             f"values: {', '.join(sorted(semantics))}."],
            rec, "low", detected={name.lower(): tokens},
            invalid=[token])
    status, risk, explanation = semantics[token]
    issues = [explanation] if status == "warning" else []
    observations = [] if status == "warning" else [explanation]
    return _result(status, value, issues, rec, risk,
                   detected={name.lower(): tokens},
                   observations=observations)


def analyse_coop(value):
    return _cross_origin(
        "Cross-Origin-Opener-Policy", value,
        {
            "unsafe-none": (
                "warning", "low",
                "COOP unsafe-none is the browser default: cross-"
                "origin windows keep a reference to this window."),
            "same-origin-allow-popups": (
                "good", "none",
                "COOP same-origin-allow-popups isolates the browsing "
                "context while keeping popups it opens usable."),
            "same-origin": (
                "good", "none",
                "COOP same-origin isolates the browsing context "
                "from cross-origin openers."),
        },
        "same-origin")


def analyse_corp(value):
    return _cross_origin(
        "Cross-Origin-Resource-Policy", value,
        {
            "cross-origin": (
                "warning", "low",
                "CORP cross-origin explicitly allows any site to "
                "load this resource; it is not strong protection. "
                "Use it only for intentionally public resources."),
            "same-site": (
                "good", "none",
                "CORP same-site limits resource loading to the "
                "same site."),
            "same-origin": (
                "good", "none",
                "CORP same-origin limits resource loading to the "
                "same origin."),
        },
        "same-origin")


def analyse_coep(value):
    return _cross_origin(
        "Cross-Origin-Embedder-Policy", value,
        {
            "unsafe-none": (
                "warning", "low",
                "COEP unsafe-none is the browser default: no "
                "cross-origin embedder restrictions."),
            "require-corp": (
                "good", "none",
                "COEP require-corp requires cross-origin resources "
                "to opt in via CORP/CORS; needed for cross-origin "
                "isolation but can break third-party embeds."),
            "credentialless": (
                "good", "none",
                "COEP credentialless loads cross-origin resources "
                "without credentials; a more compatible path to "
                "cross-origin isolation than require-corp."),
        },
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


def _header_map(headers):
    """Case-insensitive map name -> list of values (duplicates kept)."""
    result = {}
    items = headers.items() if hasattr(headers, "items") else headers
    for name, value in items:
        result.setdefault(str(name).lower(), []).extend(_values(value))
    return result


def analyse_headers(headers, is_https):
    """Analyse all 9 headers.

    ``headers`` may be a mapping of name -> str or name -> list of
    values (duplicate headers preserved), or an iterable of
    (name, value) pairs.
    """
    lowered = _header_map(headers)
    results = {}
    csp_values = lowered.get("content-security-policy")
    for name in HEADERS:
        value = lowered.get(name.lower())
        if name == "Content-Security-Policy":
            results[name] = analyse_csp(
                value, lowered.get("content-security-policy-report-only"))
        elif name == "Strict-Transport-Security":
            results[name] = analyse_hsts(value, is_https)
        elif name == "X-Frame-Options":
            results[name] = analyse_xfo(
                value,
                csp_covers_framing=csp_frame_ancestors_restrictive(csp_values))
        else:
            results[name] = ANALYSERS[name](value)
    return results


# ------------------------------------------------- information disclosure

_VERSION_RE = re.compile(r"\d+\.\d+")


def analyse_info_headers(headers):
    """Unscored information-disclosure observations.

    Generic/masked values (e.g. ``Server: cloudflare``) are
    informational only; versioned banners are a low-severity
    fingerprinting observation, never a confirmed vulnerability.
    """
    lowered = _header_map(headers)
    results = []
    for name in INFO_HEADERS:
        for value in lowered.get(name.lower(), []):
            value = value.strip()
            if not value:
                continue
            versioned = bool(_VERSION_RE.search(value))
            results.append({
                "header": name,
                "value": value,
                "version_disclosed": versioned,
                "severity": "low" if versioned else "info",
                "observation": (
                    f"{name} discloses a versioned banner "
                    f"('{value}'), which helps fingerprint the stack."
                    if versioned else
                    f"{name} discloses a generic value ('{value}'); "
                    "this is informational, not a confirmed "
                    "vulnerability."),
            })
    return results


# ------------------------------------------------- additional (unscored)

def _analyse_cookies(cookie_values, is_https):
    cookies = []
    for raw in cookie_values:
        # One Set-Cookie header = one cookie. Never comma-split:
        # Expires dates contain commas.
        parts = [p.strip() for p in raw.split(";")]
        if not parts or "=" not in parts[0]:
            continue
        name = parts[0].split("=", 1)[0].strip()
        attrs = {}
        for part in parts[1:]:
            if "=" in part:
                k, v = part.split("=", 1)
                attrs[k.strip().lower()] = v.strip()
            elif part:
                attrs[part.lower()] = True
        issues = []
        if is_https and "secure" not in attrs:
            issues.append("missing Secure (cookie can travel over HTTP)")
        if "httponly" not in attrs:
            issues.append("missing HttpOnly (readable by JavaScript; "
                          "confirm this cookie needs JS access)")
        samesite = str(attrs.get("samesite", "")).lower()
        if not samesite:
            issues.append("missing SameSite (browser default Lax applies)")
        elif samesite == "none" and "secure" not in attrs:
            issues.append("SameSite=None without Secure is rejected "
                          "by modern browsers")
        cookies.append({
            "name": name,  # name only; cookie values are never reported
            "attributes": sorted(attrs),
            "issues": issues,
            "status": "warning" if issues else "good",
        })
    return cookies


def analyse_additional_headers(headers, is_https):
    """Separate unscored checks: cookies, CORS, cache.

    These never affect the nine-header score. Wildcard CORS and
    cache policies are context-dependent and reported as
    observations unless a concrete unsafe combination is present.
    """
    lowered = _header_map(headers)
    result = {
        "cookies": _analyse_cookies(lowered.get("set-cookie", []), is_https),
        "cors": None,
        "cache_control": None,
    }
    acao = lowered.get("access-control-allow-origin", [])
    if acao:
        value = acao[0].strip()
        credentials = (lowered.get("access-control-allow-credentials",
                                   [""])[0].strip().lower() == "true")
        issues, observations = [], []
        if value == "*" and credentials:
            issues.append(
                "Access-Control-Allow-Origin '*' with credentials "
                "is an unsafe/invalid combination; browsers reject "
                "credentialed reads, and the intent should be fixed "
                "to an explicit origin allowlist.")
        elif value == "*":
            observations.append(
                "Wildcard CORS allows any site to read this "
                "response. That is fine for intentionally public "
                "resources and a problem for private data — context "
                "decides.")
        elif credentials:
            observations.append(
                "Credentialed CORS for a specific origin; confirm "
                "the origin is allowlisted, not reflected from the "
                "request.")
        result["cors"] = {
            "allow_origin": value,
            "allow_credentials": credentials,
            "issues": issues,
            "observations": observations,
            "status": "warning" if issues else "good",
        }
    cache = lowered.get("cache-control", [])
    if cache:
        directives = {}
        for part in cache[0].split(","):
            part = part.strip().lower()
            if not part:
                continue
            if "=" in part:
                k, v = part.split("=", 1)
                directives[k.strip()] = v.strip()
            else:
                directives[part] = True
        observations = []
        if "no-store" in directives:
            observations.append("no-store: response must not be stored.")
        elif "private" in directives:
            observations.append(
                "private: shared caches must not store this response.")
        elif "public" in directives:
            observations.append(
                "public: shared caches may store this response; "
                "confirm it contains no private data.")
        else:
            observations.append(
                "No explicit storage directive; caching behaviour "
                "depends on other headers. no-store is not mandatory "
                "for every resource.")
        result["cache_control"] = {
            "value": cache[0],
            "directives": directives,
            "issues": [],
            "observations": observations,
            "status": "good",
        }
    return result
