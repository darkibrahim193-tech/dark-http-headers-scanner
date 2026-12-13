"""HTML report generation (Phase 06).

Standalone, responsive, print-friendly. No CDN, no JavaScript.
All untrusted values are HTML-escaped.
"""
import html as html_lib

from .common import (DEVELOPER, LIMITATIONS, NOT_AVAILABLE, TOOL_NAME,
                     TOOL_VERSION, executive_summary, generated_at,
                     severity_counts, text, tls_lines, validate_result)


def _esc(value):
    return html_lib.escape(str(value), quote=True) \
        if value is not None else ""


def _header_rows(result):
    rows = []
    for name, r in (result.get("headers") or {}).items():
        r = r or {}
        status = str(r.get("status", "unknown"))
        badge = {"good": "GOOD", "warning": "WEAK",
                 "missing": "MISSING", "bad": "BAD",
                 "n/a": "N/A"}.get(status, status.upper())
        issues = "<br>".join(_esc(i) for i in r.get("issues") or []) or "—"
        rows.append(
            f"<tr><td>{_esc(name)}</td>"
            f"<td class='{_esc(status)}'>{badge}</td>"
            f"<td class='wrap'>{_esc(r.get('value')) or '(not present)'}</td>"
            f"<td class='wrap'>{issues}</td>"
            f"<td class='wrap'>{_esc(r.get('recommendation'))}</td></tr>"
        )
    return "\n".join(rows) or \
        f"<tr><td colspan='5'>{NOT_AVAILABLE}</td></tr>"


def _finding_blocks(findings, title_key="title",
                    details_key="details", fix_key="recommendation"):
    blocks = []
    for f in findings or []:
        severity = str(f.get("severity", "info")).lower()
        blocks.append(
            f"<div class='finding {_esc(severity)}'>"
            f"<strong>[{_esc(severity.upper())}] "
            f"{_esc(f.get(title_key))}</strong><br>"
            f"<span class='wrap'>{_esc(f.get(details_key))}</span><br>"
            f"<em>Fix: {_esc(f.get(fix_key))}</em></div>"
        )
    return "\n".join(blocks)


def generate_html_report(result):
    validate_result(result)
    counts = severity_counts(result)
    findings = _finding_blocks(result.get("findings")) or \
        "<p>No findings — all checked headers look good.</p>"
    tls = result.get("tls") or {}
    tls_findings = _finding_blocks(
        tls.get("findings"), details_key="description",
        fix_key="remediation")
    tls_rows = "\n".join(
        f"<tr><th>{_esc(label)}</th><td class='wrap'>{_esc(value)}</td></tr>"
        for label, value in tls_lines(result))
    deductions = "".join(
        f"<li>-{_esc(d.get('points_lost'))} pts — "
        f"<strong>{_esc(d.get('header'))}</strong>: "
        f"{_esc(d.get('reason'))}</li>"
        for d in result.get("deductions") or []
    ) or "<li>No deductions.</li>"
    redirects = "".join(
        f"<li>{_esc(hop.get('status'))}: "
        f"<span class='wrap'>{_esc(hop.get('from'))}</span> → "
        f"<span class='wrap'>{_esc(hop.get('to'))}</span>"
        + (" <strong>(HTTPS downgrade)</strong>"
           if hop.get("https_downgrade") else "") + "</li>"
        for hop in result.get("redirects") or []
    ) or "<li>No redirects observed.</li>"
    warnings = "".join(
        f"<li>{_esc(w)}</li>" for w in result.get("warnings") or [])
    limitations = "".join(f"<li>{_esc(item)}</li>" for item in LIMITATIONS)
    risk_summary = " · ".join(
        f"{name}: {count}" for name, count in counts.items())
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security Headers Report — {_esc(text(result.get('target_url')))}</title>
<style>
body{{background:#050a0f;color:#d7f5e3;font-family:ui-monospace,Menlo,Consolas,monospace;max-width:960px;margin:0 auto;padding:20px;line-height:1.5}}
h1,h2{{color:#00e5ff}} table{{border-collapse:collapse;width:100%;font-size:13px}}
td,th{{border:1px solid #123;padding:6px;text-align:left;vertical-align:top}}
.wrap{{overflow-wrap:anywhere;word-break:break-word}}
.good{{color:#00ff88}} .warning{{color:#ffcc00}} .missing{{color:#ff5555}}
.bad{{color:#ff2222;font-weight:bold}} .n\\/a{{color:#8ab}}
.finding{{border-left:4px solid #ff5555;padding:8px;margin:8px 0;background:#0d1117}}
.finding.low{{border-color:#ffcc00}} .finding.medium{{border-color:#ff8800}}
.finding.info{{border-color:#00e5ff}} .finding.critical{{border-color:#ff0000}}
.score{{font-size:42px;color:#00ff88}} .meta{{color:#8ab}}
@media (max-width:640px){{body{{padding:10px}}table{{font-size:11px}}.score{{font-size:30px}}}}
@media print{{body{{background:#fff;color:#111}}h1,h2{{color:#003344}}
.finding{{background:#f4f4f4}}td,th{{border-color:#999}}}}
</style></head><body>
<h1>{TOOL_NAME} v{TOOL_VERSION}</h1>
<p class="meta">Developer: {DEVELOPER} — Cyber Security Expert &amp; Bug Hunter<br>
Report generated: {_esc(generated_at(result))}</p>
<p><strong>Target:</strong> <span class="wrap">{_esc(text(result.get('target_url')))}</span><br>
<strong>Final URL:</strong> <span class="wrap">{_esc(text(result.get('final_url')))}</span><br>
<strong>Scan time:</strong> {_esc(text(result.get('scan_time')))}<br>
<strong>HTTP status:</strong> {_esc(text(result.get('status_code')))} &nbsp;
<strong>HTTPS:</strong> {'Yes' if result.get('is_https') else 'No'} &nbsp;
<strong>Redirects:</strong> {_esc(text(result.get('redirect_count')))} &nbsp;
<strong>Duration:</strong> {_esc(text(result.get('elapsed_ms')))} ms<br>
<strong>Server:</strong> <span class="wrap">{_esc(text(result.get('server'), 'Not disclosed'))}</span></p>
<p class="score">{_esc(text(result.get('score')))}/100 — Grade {_esc(text(result.get('grade')))} ({_esc(text(result.get('grade_label')))})</p>
<h2>Executive Summary</h2>
<p>{_esc(executive_summary(result))}</p>
<p class="meta">Risk summary — {_esc(risk_summary)}</p>
<h2>Header Analysis</h2>
<table><tr><th>Header</th><th>Status</th><th>Value</th><th>Issues</th><th>Recommended</th></tr>
{_header_rows(result)}
</table>
<h2>TLS / HTTPS Analysis</h2>
<table>{tls_rows}</table>
{tls_findings}
<h2>Redirects</h2>
<ul>{redirects}</ul>
<h2>Findings</h2>
{findings}
<h2>Score Deductions</h2>
<ul>{deductions}</ul>
{('<h2>Warnings</h2><ul>' + warnings + '</ul>') if warnings else ''}
<h2>Technical Details &amp; Limitations</h2>
<ul>{limitations}</ul>
</body></html>
"""
