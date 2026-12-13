"""PDF report generation via ReportLab (Phase 06).

SECURITY: every externally controlled string is XML-escaped before
it enters a ReportLab Paragraph, so target URLs, header values,
certificate fields and error text can never be interpreted as
markup. Only fixed template tags (<b>, <i>, <br/>) are literal.
"""
from io import BytesIO
from xml.sax.saxutils import escape as xml_escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (Paragraph, SimpleDocTemplate, Spacer,
                                Table, TableStyle)

from .common import (DEVELOPER, LIMITATIONS, NOT_AVAILABLE, TOOL_NAME,
                     TOOL_VERSION, executive_summary, generated_at,
                     severity_counts, text, tls_lines, validate_result)


def _esc(value):
    """Escape untrusted text for ReportLab Paragraph markup."""
    if value is None:
        return ""
    cleaned = str(value).replace("\r", " ").replace("\n", " ")
    # Standard PDF fonts cover Latin-1; replace anything else rather
    # than crash or corrupt the document.
    cleaned = cleaned.encode("latin-1", "replace").decode("latin-1")
    return xml_escape(cleaned, {'"': "&quot;", "'": "&apos;"})


def _footer(canvas, doc):
    canvas.saveState()
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(colors.HexColor("#555555"))
    canvas.drawString(
        15 * mm, 12 * mm,
        f"{TOOL_NAME} v{TOOL_VERSION} — {DEVELOPER}")
    canvas.drawRightString(
        A4[0] - 15 * mm, 12 * mm, f"Page {doc.page}")
    canvas.restoreState()


def generate_pdf_report(result):
    validate_result(result)
    buf = BytesIO()
    styles = getSampleStyleSheet()
    title = ParagraphStyle("Title2", parent=styles["Title"], fontSize=17,
                           leading=21,
                           textColor=colors.HexColor("#003344"))
    h2 = ParagraphStyle("H2", parent=styles["Heading2"], fontSize=13,
                        leading=16, spaceBefore=12,
                        textColor=colors.HexColor("#003344"))
    body = ParagraphStyle("Body", parent=styles["BodyText"],
                          fontSize=10, leading=14, splitLongWords=1)
    cell = ParagraphStyle("Cell", parent=body, fontSize=8, leading=10)
    cell_bold = ParagraphStyle("CellBold", parent=cell,
                               fontName="Helvetica-Bold")

    def p(value, style=body):
        return Paragraph(_esc(value), style)

    def labelled(label, value):
        return Paragraph(f"<b>{_esc(label)}:</b> {_esc(value)}", body)

    counts = severity_counts(result)
    story = [
        p(f"{TOOL_NAME} v{TOOL_VERSION}", title),
        p(f"Developer: {DEVELOPER} — Cyber Security Expert & "
          "Bug Hunter", body),
        p(f"Report generated: {generated_at(result)}", body),
        Spacer(1, 8),
        labelled("Target", text(result.get("target_url"))),
        labelled("Final URL", text(result.get("final_url"))),
        labelled("Scan time", text(result.get("scan_time"))),
        Paragraph(
            f"<b>HTTP status:</b> {_esc(text(result.get('status_code')))}"
            f" &nbsp; <b>HTTPS:</b> "
            f"{'Yes' if result.get('is_https') else 'No'}"
            f" &nbsp; <b>Redirects:</b> "
            f"{_esc(text(result.get('redirect_count')))}"
            f" &nbsp; <b>Duration:</b> "
            f"{_esc(text(result.get('elapsed_ms')))} ms", body),
        labelled("Server", text(result.get("server"), "Not disclosed")),
        Spacer(1, 8),
        Paragraph(
            f"<b>Security score: {_esc(text(result.get('score')))}/100"
            f" — Grade {_esc(text(result.get('grade')))} "
            f"({_esc(text(result.get('grade_label')))})</b>", body),
        Paragraph("Executive Summary", h2),
        p(executive_summary(result)),
        p("Risk summary: " + ", ".join(
            f"{k}={v}" for k, v in counts.items())),
        Paragraph("Header Analysis", h2),
    ]

    rows = [[Paragraph("<b>Header</b>", cell_bold),
             Paragraph("<b>Status</b>", cell_bold),
             Paragraph("<b>Value / Issue</b>", cell_bold),
             Paragraph("<b>Recommendation</b>", cell_bold)]]
    headers = result.get("headers") or {}
    if not headers:
        rows.append([p(NOT_AVAILABLE, cell), p("", cell),
                     p("", cell), p("", cell)])
    for name, r in headers.items():
        r = r or {}
        value = r.get("value") or "(not present)"
        issues = "; ".join(r.get("issues") or [])
        rows.append([
            p(name, cell),
            p(str(r.get("status", "unknown")).upper(), cell),
            p(f"{value} {issues}".strip(), cell),
            p(r.get("recommendation"), cell),
        ])
    table = Table(rows, colWidths=[105, 55, 175, 145], repeatRows=1)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#003344")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
    ]))
    story.append(table)

    story.append(Paragraph("TLS / HTTPS Analysis", h2))
    tls_rows = [[p(label, cell_bold), p(value, cell)]
                for label, value in tls_lines(result)]
    tls_table = Table(tls_rows, colWidths=[150, 330], repeatRows=0)
    tls_table.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
    ]))
    story.append(tls_table)
    tls = result.get("tls") or {}
    for f in tls.get("findings") or []:
        story.append(Paragraph(
            f"<b>[{_esc(str(f.get('severity', 'info')).upper())}] "
            f"{_esc(f.get('title'))}</b><br/>"
            f"{_esc(f.get('description'))}<br/>"
            f"<i>Fix: {_esc(f.get('remediation'))}</i>", body))
        story.append(Spacer(1, 6))

    story.append(Paragraph("Redirects", h2))
    redirects = result.get("redirects") or []
    if not redirects:
        story.append(p("No redirects observed."))
    for hop in redirects:
        suffix = " (HTTPS downgrade)" if hop.get("https_downgrade") else ""
        story.append(p(
            f"{hop.get('status')}: {hop.get('from')} -> "
            f"{hop.get('to')}{suffix}"))

    story.append(Paragraph("Findings", h2))
    findings = result.get("findings") or []
    if not findings:
        story.append(p("No findings — all checked headers look good."))
    for f in findings:
        story.append(Paragraph(
            f"<b>[{_esc(str(f.get('severity', 'info')).upper())}] "
            f"{_esc(f.get('title'))}</b><br/>"
            f"{_esc(f.get('details'))}<br/>"
            f"<i>Fix: {_esc(f.get('recommendation'))}</i>", body))
        story.append(Spacer(1, 6))

    story.append(Paragraph("Score Deductions", h2))
    deductions = result.get("deductions") or []
    if not deductions:
        story.append(p("No deductions."))
    for d in deductions:
        story.append(Paragraph(
            f"-{_esc(d.get('points_lost'))} pts — "
            f"<b>{_esc(d.get('header'))}</b>: {_esc(d.get('reason'))}",
            body))

    warnings = result.get("warnings") or []
    if warnings:
        story.append(Paragraph("Warnings", h2))
        for warning in warnings:
            story.append(p(f"- {warning}"))

    story.append(Paragraph("Limitations", h2))
    for limitation in LIMITATIONS:
        story.append(p(f"- {limitation}"))

    doc = SimpleDocTemplate(
        buf, pagesize=A4,
        title="DARK HTTP Headers Scanner Report",
        author=DEVELOPER,
        leftMargin=15 * mm, rightMargin=15 * mm,
        topMargin=15 * mm, bottomMargin=18 * mm)
    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    return buf.getvalue()
