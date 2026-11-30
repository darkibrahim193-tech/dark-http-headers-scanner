"""Plain-text report generation."""


def generate_txt_report(result):
    lines = []
    lines.append("=" * 64)
    lines.append("DARK HTTP SECURITY HEADERS SCANNER — v4.0.4")
    lines.append("Developer: DARK IBRAHIM | Bug Bounty Hunter & Cyber Security Expert")
    lines.append("=" * 64)
    lines.append(f"Target URL   : {result['target_url']}")
    lines.append(f"Final URL    : {result['final_url']}")
    lines.append(f"Scan time    : {result['scan_time']}")
    lines.append(f"HTTP status  : {result['status_code']}")
    lines.append(f"HTTPS        : {'Yes' if result['is_https'] else 'No'}")
    lines.append(f"Redirects    : {result['redirect_count']}")
    if result.get("server"):
        lines.append(f"Server       : {result['server']}")
    lines.append("")
    lines.append(f"Security score: {result['score']}/100  (Grade {result['grade']} — {result['grade_label']})")
    lines.append("")
    lines.append("-" * 64)
    lines.append("HEADER ANALYSIS")
    lines.append("-" * 64)
    for name, r in result["headers"].items():
        lines.append(f"[{r['status'].upper():7}] {name}")
        lines.append(f"         Value : {r['value'] or '(not present)'}")
        for issue in r["issues"]:
            lines.append(f"         Issue : {issue}")
        if r["status"] != "good":
            lines.append(f"         Fix   : {r['recommendation']}")
    lines.append("")
    lines.append("-" * 64)
    lines.append("FINDINGS (by severity)")
    lines.append("-" * 64)
    if not result["findings"]:
        lines.append("No findings — all checked headers look good.")
    for f in result["findings"]:
        lines.append(f"[{f['severity'].upper():8}] {f['title']}")
        lines.append(f"         {f['details']}")
        lines.append(f"         Fix: {f['recommendation']}")
    lines.append("")
    lines.append("-" * 64)
    lines.append("SCORE DEDUCTIONS")
    lines.append("-" * 64)
    if not result["deductions"]:
        lines.append("No deductions.")
    for d in result["deductions"]:
        lines.append(f"  -{d['points_lost']} pts  {d['header']}: {d['reason']}")
    lines.append("")
    lines.append("Note: This is a passive header scan. A good score does not")
    lines.append("guarantee a site is fully secure — it only measures HTTP")
    lines.append("security header configuration.")
    lines.append("=" * 64)
    return "\n".join(lines) + "\n"
