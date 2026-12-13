"""Weighted, context-aware security scoring engine (Phase 04).

DARK HTTP SECURITY HEADERS SCANNER v4.0.4 — DARK IBRAHIM

Scoring policy (documented, deterministic)
------------------------------------------
Weights are the established nine-header model, unchanged, totalling
100: CSP 25, HSTS 15, X-Frame-Options 10, X-Content-Type-Options 10,
Referrer-Policy 5, Permissions-Policy 10, COOP 10, CORP 5, COEP 10.
COOP+CORP+COEP together carry 25 — the same as CSP — which is the
established model; it is documented here rather than silently changed.

Credit by status:
  good    -> full weight
  warning -> weight x WARNING_CREDIT_FRACTIONS[risk]
             (low 0.75, medium 0.50, high 0.25, critical 0.00)
             A minor warning therefore loses far less than a
             dangerous configuration; half credit is not automatic.
  bad     -> 0 (present but invalid/conflicting: no protection)
  missing -> 0
  n/a     -> excluded; applicable weights are rescaled to 100.
             HSTS is n/a on plain HTTP and is never penalised there.

Formula:
  applicable  = sum of weights of non-n/a headers
  earned      = sum of credited weights
  header_score = earned / applicable * 100
  final_score  = header_score, except plain HTTP is capped at
                 HTTP_SCORE_CAP (79, grade C): headers delivered
                 over HTTP can be stripped or modified in transit,
                 so an excellent grade would be misleading. The cap
                 is the ONLY transport adjustment — there is no
                 additional flat penalty, and it never double-counts
                 HSTS (already excluded as n/a).
  score        = final_score rounded half-up to an integer, 0..100

Deductions are expressed in final-score points (rescaled the same
way), so: sum(deductions) + final_score == 100, within the final
integer rounding. Informational findings never deduct points, and
no finding deducts separately from its header score (no
double-counting). Cookie/CORS/Cache-Control analysis (Phase 03) is
unscored and does not affect this 100-point model.

Grades (unchanged): A+ >=95, A >=90, B >=80, C >=70, D >=50, F <50.
Labels describe header configuration only — never "secure" or
"guaranteed safe".
"""

import math
import re
from typing import Dict, List, Tuple

from .headers import HEADERS

WARNING_CREDIT_FRACTIONS = {
    "none": 0.75,
    "low": 0.75,
    "medium": 0.50,
    "high": 0.25,
    "critical": 0.00,
}
HTTP_SCORE_CAP = 79
GRADE_THRESHOLDS = [(95, "A+"), (90, "A"), (80, "B"), (70, "C"), (50, "D")]

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3,
                   "info": 4, "none": 5}
_VERSION_RE = re.compile(r"\d+\.\d+")


def grade_for(score: float) -> str:
    score = max(0, min(100, score))
    for threshold, grade in GRADE_THRESHOLDS:
        if score >= threshold:
            return grade
    return "F"


def grade_label(grade: str) -> str:
    return {
        "A+": "Excellent",
        "A": "Very Good",
        "B": "Good",
        "C": "Moderate",
        "D": "Weak",
        "F": "Critical",
    }.get(grade, "Unknown")


def _round_half_up(value: float) -> int:
    return int(math.floor(value + 0.5))


def _credit_fraction(result: dict) -> float:
    status = result.get("status")
    if status == "good":
        return 1.0
    if status == "warning":
        return WARNING_CREDIT_FRACTIONS.get(result.get("risk"), 0.50)
    return 0.0  # bad / missing / unknown: no credit


def _compute(analysis: dict, is_https: bool) -> dict:
    applicable = 0.0
    earned_total = 0.0
    breakdown: Dict[str, dict] = {}
    raw_deductions = []  # (header, raw points lost, reason, status, risk)

    for name, meta in HEADERS.items():
        weight = float(meta["weight"])
        result = analysis.get(name) or {
            "status": "missing", "risk": "medium",
            "issues": [f"{name} was not analysed."],
        }
        status = result.get("status", "missing")
        # HSTS is never applicable on plain HTTP, whatever the
        # analyzer returned; other n/a results are honoured too.
        if status == "n/a" or (name == "Strict-Transport-Security"
                                and not is_https):
            breakdown[name] = {
                "weight": meta["weight"], "earned": 0,
                "status": "n/a", "risk": result.get("risk", "none"),
                "credit_fraction": None,
                "note": "Not applicable; excluded and rescaled",
            }
            continue
        fraction = _credit_fraction(result)
        earned = weight * fraction
        applicable += weight
        earned_total += earned
        breakdown[name] = {
            "weight": meta["weight"],
            "earned": round(earned, 2),
            "status": status,
            "risk": result.get("risk", "none"),
            "credit_fraction": fraction,
        }
        if earned < weight:
            reason = "; ".join(result.get("issues") or []) or \
                f"{name} is {status}."
            raw_deductions.append(
                (name, weight - earned, reason, status,
                 result.get("risk", "none")))

    scale = 100.0 / applicable if applicable else 0.0
    header_score = earned_total * scale
    transport_adjustment = 0.0
    final_exact = header_score
    if not is_https and header_score > HTTP_SCORE_CAP:
        transport_adjustment = header_score - HTTP_SCORE_CAP
        final_exact = float(HTTP_SCORE_CAP)
    final_exact = max(0.0, min(100.0, final_exact))
    score = _round_half_up(final_exact)

    deductions: List[dict] = []
    for name, lost, reason, status, risk in raw_deductions:
        deductions.append({
            "header": name,
            "points_lost": round(lost * scale, 2),
            "reason": reason,
            "status": status,
            "risk": risk,
        })
    if transport_adjustment > 0:
        deductions.append({
            "header": "HTTPS",
            "points_lost": round(transport_adjustment, 2),
            "reason": (
                "Site is served over plain HTTP. Headers can be "
                "stripped or modified in transit, so the score is "
                f"capped at {HTTP_SCORE_CAP} (grade C) regardless "
                "of header configuration."),
            "status": "missing",
            "risk": "high",
        })

    # Reconcile rounding: deductions must sum to exactly
    # 100 - final_exact (to 2 decimals). Absorb the residual into
    # the largest deduction so no unexplained discrepancy remains.
    if deductions:
        target_total = round(100.0 - final_exact, 2)
        residual = round(
            target_total - sum(d["points_lost"] for d in deductions), 2)
        if residual:
            largest = max(deductions, key=lambda d: d["points_lost"])
            largest["points_lost"] = round(
                largest["points_lost"] + residual, 2)

    explanation = {
        "max_applicable_points": applicable,
        "earned_points": round(earned_total, 2),
        "header_score": round(header_score, 2),
        "transport_adjustment": round(transport_adjustment, 2),
        "http_score_cap": None if is_https else HTTP_SCORE_CAP,
        "final_score_exact": round(final_exact, 2),
        "final_score": score,
        "grade": grade_for(score),
        "grade_label": grade_label(grade_for(score)),
        "total_deductions": round(
            sum(d["points_lost"] for d in deductions), 2),
        "formula": (
            "score = earned/applicable*100"
            + ("" if is_https else f", capped at {HTTP_SCORE_CAP} for HTTP")
            + ", rounded half-up"),
    }
    return {
        "score": score,
        "grade": explanation["grade"],
        "deductions": deductions,
        "breakdown": breakdown,
        "explanation": explanation,
    }


def score_headers(analysis: dict, is_https: bool) -> Tuple[int, str, list, dict]:
    """Score analysed headers.

    Returns (score, grade, deductions, breakdown) — the established
    signature. Deductions are in final-score points and reconcile:
    sum(points_lost) + score == 100 within integer rounding.
    """
    computed = _compute(analysis, is_https)
    return (computed["score"], computed["grade"],
            computed["deductions"], computed["breakdown"])


def explain_score(analysis: dict, is_https: bool) -> dict:
    """Full arithmetic explanation of the score (additive API)."""
    return _compute(analysis, is_https)["explanation"]


def _finding_category(status: str, risk: str) -> str:
    if status == "bad":
        return "confirmed_misconfiguration"
    if status == "warning" and risk in ("high", "critical"):
        return "confirmed_misconfiguration"
    if status in ("warning", "missing"):
        return "potential_weakness"
    return "informational"


def build_findings(analysis: dict, is_https: bool, status_code,
                   server_info) -> List[dict]:
    """Flatten analysis into severity-classified findings.

    Missing headers are potential weaknesses, not confirmed
    vulnerabilities. Informational items (generic server value,
    non-200 final status) carry severity "info" and never deduct
    points beyond the header/transport scoring already applied.
    """
    findings: List[dict] = []
    seen = set()

    def add(finding):
        key = (finding["header"], finding["title"])
        if key not in seen:
            seen.add(key)
            findings.append(finding)

    for name, result in analysis.items():
        status = result.get("status")
        if status in ("good", "n/a"):
            continue
        risk = result.get("risk", "low")
        add({
            "title": f"{name}: {str(status).title()}",
            "severity": risk,
            "header": name,
            "status": status,
            "category": _finding_category(status, risk),
            "details": "; ".join(result.get("issues") or []),
            "recommendation": result.get("recommendation", ""),
        })

    if not is_https:
        add({
            "title": "Site does not use HTTPS",
            "severity": "high",
            "header": "HTTPS",
            "status": "missing",
            "category": "confirmed_misconfiguration",
            "details": (
                "The site is served over plain HTTP. All traffic, "
                "including headers, can be read or changed in "
                "transit. The score is capped at "
                f"{HTTP_SCORE_CAP} for this reason; HSTS is not "
                "separately penalised on HTTP."),
            "recommendation": (
                "Obtain a TLS certificate (e.g. free via Let's "
                "Encrypt) and redirect all HTTP traffic to HTTPS."),
        })

    if server_info:
        versioned = bool(_VERSION_RE.search(str(server_info)))
        add({
            "title": "Server information disclosed",
            "severity": "low" if versioned else "info",
            "header": "Server",
            "status": "warning",
            "category": "informational",
            "details": (
                f"The server reveals identifying information: "
                f"{server_info}. "
                + ("A versioned banner helps attackers fingerprint "
                   "the stack; it is not by itself a confirmed "
                   "vulnerability."
                   if versioned else
                   "This is a generic/masked value (for example a "
                   "reverse proxy name), not a confirmed vulnerable "
                   "server version.")),
            "recommendation": (
                "Hide or minimise Server / X-Powered-By headers "
                "(e.g. server_tokens off; in Nginx, expose only a "
                "generic value)."),
        })

    if isinstance(status_code, int) and status_code >= 400:
        add({
            "title": f"Final response was HTTP {status_code}",
            "severity": "info",
            "header": "HTTP Status",
            "status": "warning",
            "category": "informational",
            "details": (
                f"The scanned URL returned HTTP {status_code}; "
                "headers were analysed on that response, which may "
                "be an error or login page rather than the intended "
                "page. This does not deduct points by itself."),
            "recommendation": (
                "Re-scan a URL that returns the intended page "
                "(HTTP 200) to assess its header configuration."),
        })

    findings.sort(key=lambda f: _SEVERITY_ORDER.get(f["severity"], 9))
    return findings
