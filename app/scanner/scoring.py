"""Weighted, context-aware security scoring engine.

DARK HTTP SECURITY HEADERS SCANNER v4.0.4 — DARK IBRAHIM

Score 0-100. Grades: A+ >=95, A >=90, B >=80, C >=70, D >=50, F <50.
Context-aware rules:
  * HSTS is only scored when the site is HTTPS. On plain HTTP the HSTS
    weight is redistributed to the other headers (it cannot apply there,
    but the missing-HTTPS finding itself costs points separately).
  * COOP / CORP / COEP carry small weights — important, but not
    universally mandatory for a plain website.
  * A header present but misconfigured scores partial credit, not zero.
"""

from .headers import HEADERS

RISK_POINTS = {"critical": 25, "high": 15, "medium": 8, "low": 3, "none": 0}


def grade_for(score):
    if score >= 95:
        return "A+"
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 50:
        return "D"
    return "F"


def grade_label(grade):
    return {
        "A+": "Excellent",
        "A": "Very Good",
        "B": "Good",
        "C": "Moderate",
        "D": "Weak",
        "F": "Critical",
    }.get(grade, "Unknown")


def score_headers(analysis, is_https):
    """Score analysed headers. Returns (score, deductions, breakdown).

    Score is the share of APPLICABLE weight earned, scaled to 100:
    HSTS is not applicable on plain HTTP, so its weight is excluded from
    the denominator there (and the missing-HTTPS finding costs 10 points
    separately). Deductions are scaled the same way so they add up.
    deductions: list of {header, points_lost, reason}
    breakdown: {header: {weight, earned, status}}
    """
    applicable = sum(
        meta["weight"] for name, meta in HEADERS.items()
        if not (name == "Strict-Transport-Security" and not is_https)
    )
    scale = 100 / applicable if applicable else 0
    earned_total = 0
    deductions = []
    breakdown = {}
    for name, meta in HEADERS.items():
        weight = meta["weight"]
        result = analysis[name]
        status = result["status"]
        if name == "Strict-Transport-Security" and not is_https:
            breakdown[name] = {"weight": weight, "earned": 0, "status": "n/a",
                               "note": "Not applicable on plain HTTP"}
            continue
        if status == "good":
            earned = weight
        elif status == "warning":
            earned = weight // 2
        elif status == "bad":
            earned = 0
        else:  # missing
            earned = 0
        earned_total += earned
        breakdown[name] = {"weight": weight, "earned": earned, "status": status}
        if earned < weight:
            reason = "; ".join(result["issues"]) or f"{name} is {status}."
            deductions.append({"header": name,
                               "points_lost": round((weight - earned) * scale),
                               "reason": reason})
    score = round(earned_total * scale)
    if not is_https:
        # Plain HTTP is a real risk, but capped so a site with otherwise
        # good headers is not scored as harshly as a site with no headers.
        score -= 10
        deductions.append({"header": "HTTPS",
                           "points_lost": 10,
                           "reason": "Site is served over plain HTTP — traffic can be intercepted or modified."})
    score = max(0, min(100, score))
    grade = grade_for(score)
    return score, grade, deductions, breakdown


def build_findings(analysis, is_https, status_code, server_info):
    """Flatten analysis into severity-classified findings for the report."""
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "none": 4}
    findings = []
    for name, result in analysis.items():
        if result["status"] in ("good", "n/a"):
            continue
        findings.append({
            "title": f"{name}: {result['status'].title()}",
            "severity": result["risk"],
            "header": name,
            "status": result["status"],
            "details": "; ".join(result["issues"]),
            "recommendation": result["recommendation"],
        })
    if not is_https:
        findings.append({
            "title": "Site does not use HTTPS",
            "severity": "high",
            "header": "HTTPS",
            "status": "missing",
            "details": "The site is served over plain HTTP. All traffic, including headers, can be read or changed in transit.",
            "recommendation": "Obtain a TLS certificate (e.g. free via Let's Encrypt) and redirect all HTTP traffic to HTTPS.",
        })
    if server_info:
        findings.append({
            "title": "Server information disclosed",
            "severity": "low",
            "header": "Server",
            "status": "warning",
            "details": f"The server reveals identifying information: {server_info}. This helps attackers fingerprint the stack.",
            "recommendation": "Hide or minimise Server / X-Powered-By headers (e.g. server_tokens off; in Nginx, expose only a generic value).",
        })
    findings.sort(key=lambda f: severity_order.get(f["severity"], 9))
    return findings
