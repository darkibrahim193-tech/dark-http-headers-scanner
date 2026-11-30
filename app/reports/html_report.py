"""HTML report generation (standalone, printable, dark cyber theme)."""
import html as html_lib


def _esc(value):
    return html_lib.escape(str(value)) if value is not None else ""


def _header_rows(result):
    rows = []
    for name, r in result["headers"].items():
        badge = {"good": "GOOD", "warning": "WEAK", "missing": "MISSING", "bad": "BAD"}.get(r["status"], r["status"])
        cls = {"good": "good", "warning": "warn", "missing": "miss", "bad": "bad"}.get(r["status"], "")
        issues = "<br>".join(_esc(i) for i in r["issues"]) or "—"
        rows.append(
            f"<tr><td>{_esc(name)}</td><td class='{cls}'>{badge}</td>"
            f"<td>{_esc(r['value']) or '(not present)'}</td>"
            f"<td>{issues}</td><td>{_esc(r['recommendation'])}</td></tr>"
        )
    return "\n".join(rows)


def generate_html_report(result):
    findings = ""
    for f in result["findings"]:
        findings += (
            f"<div class='finding {_esc(f['severity'])}'>"
            f"<strong>[{_esc(f['severity'].upper())}] {_esc(f['title'])}</strong><br>"
            f"{_esc(f['details'])}<br><em>Fix: {_esc(f['recommendation'])}</em></div>\n"
        ) or ""
    if not findings:
        findings = "<p>No findings — all checked headers look good.</p>"
    deductions = "".join(
        f"<li>-{d['points_lost']} pts — <strong>{_esc(d['header'])}</strong>: {_esc(d['reason'])}</li>"
        for d in result["deductions"]
    ) or "<li>No deductions.</li>"
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security Headers Report — {_esc(result['target_url'])}</title>
<style>
body{{background:#050a0f;color:#d7f5e3;font-family:monospace,monospace,monospace,monospace;max-width:900px;margin:0 auto;padding:20px}}
h1,h2{{color:#00e5ff}} table{{border-collapse:collapse;width:100%;font-size:13px}}
td,th{{border:1px solid #123;padding:6px;text-align:left;vertical-align:top}}
.good{{color:#00ff88}} .warn{{color:#ffcc00}} .miss{{color:#ff5555}} .bad{{color:#ff2222;font-weight:bold}}
.finding{{border-left:4px solid #ff5555;padding:8px;margin:8px 0;background:#0d1117}}
.finding.low{{border-color:#ffcc00}} .finding.medium{{border-color:#ff8800}}
.score{{font-size:42px;color:#00ff88}} .meta{{color:#8ab}}
</style></head><body>
<h1>DARK HTTP SECURITY HEADERS SCANNER v4.0.4</h1>
<p class="meta">Developer: DARK IBRAHIM — Bug Bounty Hunter &amp; Cyber Security Expert</p>
<p><strong>Target:</strong> {_esc(result['target_url'])}<br>
<strong>Final URL:</strong> {_esc(result['final_url'])}<br>
<strong>Scan time:</strong> {_esc(result['scan_time'])}<br>
<strong>HTTP status:</strong> {result['status_code']} &nbsp; <strong>HTTPS:</strong> {'Yes' if result['is_https'] else 'No'} &nbsp; <strong>Redirects:</strong> {result['redirect_count']}</p>
<p class="score">{result['score']}/100 — Grade {result['grade']} ({result['grade_label']})</p>
<h2>Header Analysis</h2>
<table><tr><th>Header</th><th>Status</th><th>Value</th><th>Issues</th><th>Recommended</th></tr>
{_header_rows(result)}
</table>
<h2>Findings</h2>
{findings}
<h2>Score Deductions</h2>
<ul>{deductions}</ul>
<p class="meta">Note: passive header scan only. A good score does not guarantee a site is fully secure.</p>
</body></html>
"""
