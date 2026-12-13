"""Plain-text report generation (Phase 06). No ANSI codes."""
import textwrap

from .common import (DEVELOPER, LIMITATIONS, NOT_AVAILABLE, TOOL_NAME,
                     TOOL_VERSION, executive_summary, generated_at,
                     severity_counts, text, tls_lines, validate_result)

_WIDTH = 72


def _wrap(value, indent="         "):
    cleaned = str(value).replace("\r", " ").replace("\n", " ")
    return textwrap.fill(cleaned, width=_WIDTH,
                         initial_indent=indent,
                         subsequent_indent=indent) or indent.rstrip()


def _section(lines, title):
    lines += ["", "-" * 64, title, "-" * 64]


def generate_txt_report(result):
    validate_result(result)
    lines = [
        "=" * 64,
        f"{TOOL_NAME} — v{TOOL_VERSION}",
        f"Developer: {DEVELOPER} | Cyber Security Expert & Bug Hunter",
        "=" * 64,
        f"Report generated : {generated_at(result)}",
        f"Target URL       : {text(result.get('target_url'))}",
        f"Final URL        : {text(result.get('final_url'))}",
        f"Scan time        : {text(result.get('scan_time'))}",
        f"HTTP status      : {text(result.get('status_code'))}",
        f"HTTPS            : {'Yes' if result.get('is_https') else 'No'}",
        f"Redirects        : {text(result.get('redirect_count'))}",
        f"Scan duration    : {text(result.get('elapsed_ms'))} ms",
        f"Server           : {text(result.get('server'), 'Not disclosed')}",
        "",
        f"Security score: {text(result.get('score'))}/100  "
        f"(Grade {text(result.get('grade'))} — "
        f"{text(result.get('grade_label'))})",
    ]
    _section(lines, "EXECUTIVE SUMMARY")
    lines.append(_wrap(executive_summary(result), indent=""))
    counts = severity_counts(result)
    lines.append(
        "Risk summary: " + ", ".join(
            f"{k}={v}" for k, v in counts.items()))

    _section(lines, "HEADER ANALYSIS")
    headers = result.get("headers") or {}
    if not headers:
        lines.append(NOT_AVAILABLE)
    for name, r in headers.items():
        r = r or {}
        lines.append(
            f"[{str(r.get('status', 'unknown')).upper():7}] {name}")
        lines.append(_wrap(f"Value : {r.get('value') or '(not present)'}"))
        for issue in r.get("issues") or []:
            lines.append(_wrap(f"Issue : {issue}"))
        if r.get("status") != "good" and r.get("recommendation"):
            lines.append(_wrap(f"Fix   : {r['recommendation']}"))

    _section(lines, "TLS / HTTPS ANALYSIS")
    for label, value in tls_lines(result):
        lines.append(_wrap(f"{label}: {value}", indent=""))
    tls = result.get("tls") or {}
    for f in tls.get("findings") or []:
        lines.append(
            f"[{str(f.get('severity', 'info')).upper():8}] "
            f"{text(f.get('title'))}")
        lines.append(_wrap(text(f.get("description"), "")))
        if f.get("remediation"):
            lines.append(_wrap(f"Fix: {f['remediation']}"))

    _section(lines, "REDIRECTS")
    redirects = result.get("redirects") or []
    if not redirects:
        lines.append("No redirects observed.")
    for hop in redirects:
        lines.append(_wrap(
            f"{hop.get('status')}: {hop.get('from')} -> {hop.get('to')}"
            + (" (HTTPS downgrade)" if hop.get("https_downgrade") else ""),
            indent=""))

    _section(lines, "FINDINGS (by severity)")
    findings = result.get("findings") or []
    if not findings:
        lines.append("No findings — all checked headers look good.")
    for f in findings:
        lines.append(
            f"[{str(f.get('severity', 'info')).upper():8}] "
            f"{text(f.get('title'))}")
        lines.append(_wrap(text(f.get("details"), "")))
        if f.get("recommendation"):
            lines.append(_wrap(f"Fix: {f['recommendation']}"))

    _section(lines, "SCORE DEDUCTIONS")
    deductions = result.get("deductions") or []
    if not deductions:
        lines.append("No deductions.")
    for d in deductions:
        lines.append(_wrap(
            f"-{d.get('points_lost')} pts  {d.get('header')}: "
            f"{d.get('reason')}", indent="  "))

    warnings = result.get("warnings") or []
    if warnings:
        _section(lines, "WARNINGS")
        for warning in warnings:
            lines.append(_wrap(f"- {warning}", indent=""))

    _section(lines, "LIMITATIONS")
    for limitation in LIMITATIONS:
        lines.append(_wrap(f"- {limitation}", indent=""))
    lines.append("=" * 64)
    return "\n".join(lines) + "\n"
