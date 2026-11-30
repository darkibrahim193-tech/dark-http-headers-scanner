"""PDF report generation via reportlab."""
from io import BytesIO

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import (Paragraph, SimpleDocTemplate, Spacer,
                                Table, TableStyle)


def generate_pdf_report(result):
    buf = BytesIO()
    styles = getSampleStyleSheet()
    title = ParagraphStyle("Title2", parent=styles["Title"], fontSize=18,
                           textColor=colors.HexColor("#003344"))
    h2 = ParagraphStyle("H2", parent=styles["Heading2"], fontSize=13,
                        textColor=colors.HexColor("#003344"))
    body = styles["BodyText"]
    story = [
        Paragraph("DARK HTTP SECURITY HEADERS SCANNER v4.0.4", title),
        Paragraph("Developer: DARK IBRAHIM — Bug Bounty Hunter &amp; Cyber Security Expert", body),
        Spacer(1, 10),
        Paragraph(f"<b>Target:</b> {result['target_url']}", body),
        Paragraph(f"<b>Final URL:</b> {result['final_url']}", body),
        Paragraph(f"<b>Scan time:</b> {result['scan_time']}", body),
        Paragraph(f"<b>HTTP status:</b> {result['status_code']} &nbsp; <b>HTTPS:</b> {'Yes' if result['is_https'] else 'No'} &nbsp; <b>Redirects:</b> {result['redirect_count']}", body),
        Spacer(1, 8),
        Paragraph(f"<b>Security score: {result['score']}/100 — Grade {result['grade']} ({result['grade_label']})</b>", body),
        Spacer(1, 10),
        Paragraph("Header Analysis", h2),
    ]
    rows = [["Header", "Status", "Value / Issue"]]
    for name, r in result["headers"].items():
        val = r["value"] or "(not present)"
        issues = "; ".join(r["issues"])
        rows.append([name, r["status"].upper(), f"{val}\n{issues}".strip()])
    table = Table(rows, colWidths=[150, 70, 280])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#003344")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    story.append(table)
    story.append(Spacer(1, 10))
    story.append(Paragraph("Findings", h2))
    if not result["findings"]:
        story.append(Paragraph("No findings — all checked headers look good.", body))
    for f in result["findings"]:
        story.append(Paragraph(
            f"<b>[{f['severity'].upper()}] {f['title']}</b><br/>{f['details']}<br/><i>Fix: {f['recommendation']}</i>",
            body))
        story.append(Spacer(1, 6))
    story.append(Paragraph("Score Deductions", h2))
    for d in result["deductions"]:
        story.append(Paragraph(f"-{d['points_lost']} pts — <b>{d['header']}</b>: {d['reason']}", body))
    story.append(Spacer(1, 10))
    story.append(Paragraph(
        "Note: passive header scan only. A good score does not guarantee a site is fully secure.",
        body))
    doc = SimpleDocTemplate(buf, pagesize=A4, title="DARK HTTP Headers Scanner Report",
                            author="DARK IBRAHIM")
    doc.build(story)
    return buf.getvalue()
