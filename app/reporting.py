from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
)
from reportlab.graphics.shapes import Drawing
from reportlab.graphics.charts.barcharts import VerticalBarChart

from .models import ScanIssue


def _severity_bg_color(level: str):
    lvl = (level or "").strip().lower()
    return {
        "critical": colors.HexColor("#991b1b"),  # red-800
        "high": colors.HexColor("#dc2626"),      # red-600
        "medium": colors.HexColor("#f59e0b"),    # amber-500
        "low": colors.HexColor("#16a34a"),       # green-600
        "info": colors.HexColor("#2563eb"),      # blue-600
    }.get(lvl, colors.HexColor("#374151"))        # gray-700 fallback


def _severity_text_color(bg):
    r, g, b = bg.red, bg.green, bg.blue
    luminance = 0.299 * r + 0.587 * g + 0.114 * b
    return colors.white if luminance < 0.5 else colors.black


def _p(text: str, style: ParagraphStyle) -> Paragraph:
    safe = (text or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    safe = safe.replace("\n", "<br/>")
    return Paragraph(safe, style)


def _label(text: str, bg):
    fg = _severity_text_color(bg)
    style = ParagraphStyle(
        name="Label",
        fontName="Helvetica-Bold",
        textColor=fg,
        backColor=bg,
        fontSize=9,
        leading=11,
        leftIndent=0,
        rightIndent=0,
        spaceAfter=4,
        spaceBefore=0,
        borderPadding=(2, 4, 2, 4),
    )
    return Paragraph(text, style)


def _build_severity_chart(issues: List[ScanIssue]) -> Optional[Drawing]:
    order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    counts: Dict[str, int] = {k: 0 for k in order}
    for i in issues:
        key = (i.severity or "").upper()
        if key in counts:
            counts[key] += 1
    total = sum(counts.values())
    if total == 0:
        return None

    width, height = 480, 240
    drawing = Drawing(width, height)
    chart = VerticalBarChart()
    chart.x = 40
    chart.y = 40
    chart.width = width - 100
    chart.height = height - 80
    chart.data = [list(counts.values())]
    chart.categoryAxis.categoryNames = order
    chart.categoryAxis.labels.boxAnchor = 'n'
    chart.valueAxis.valueMin = 0
    chart.barLabelFormat = '%d'
    chart.barLabels.fontSize = 9

    colors_list = [
        _severity_bg_color("critical"),
        _severity_bg_color("high"),
        _severity_bg_color("medium"),
        _severity_bg_color("low"),
        _severity_bg_color("info"),
    ]
    for idx, col in enumerate(colors_list):
        try:
            chart.bars[idx].fillColor = col
        except Exception:
            pass

    drawing.add(chart)
    return drawing


def generate_pdf_report(
    target_url: str,
    issues: List[ScanIssue],
    gpt_summary: Optional[str],
    remediation_items: Optional[List[str]],
    pages_crawled: int,
    meta: Dict[str, str],
    output_path: Path,
) -> None:
    styles = getSampleStyleSheet()
    body_style = styles["BodyText"]
    body_style.leading = 12
    small_style = ParagraphStyle(
        name="Small",
        parent=styles["BodyText"],
        fontSize=9,
        leading=11,
    )
    title_style = styles["Title"]

    doc = SimpleDocTemplate(str(output_path), pagesize=A4, leftMargin=2 * cm, rightMargin=2 * cm)

    story: List = []

    title = f"AI Pentest Report — {target_url}"
    story.append(Paragraph(title, title_style))
    story.append(Spacer(1, 0.25 * cm))

    meta_text = (
        f"Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}"
    )
    story.append(_p(meta_text, small_style))
    story.append(Spacer(1, 0.35 * cm))

    story.append(Paragraph("Executive Summary", styles["Heading2"]))
    story.append(_p(gpt_summary or "No AI summary available.", body_style))
    story.append(Spacer(1, 0.35 * cm))

    if remediation_items:
        story.append(Paragraph("Prioritized Remediation", styles["Heading2"]))
        bullets = "\n".join(f"• {item}" for item in remediation_items)
        story.append(_p(bullets, body_style))
        story.append(Spacer(1, 0.35 * cm))

    chart = _build_severity_chart(issues)
    if chart is not None:
        story.append(Paragraph("Findings by Severity", styles["Heading2"]))
        story.append(chart)
        story.append(Spacer(1, 0.35 * cm))

    # Dedicated network exposure section from port scan
    port_issues = [i for i in issues if (i.category or '').lower() == 'network exposure']
    if port_issues:
        story.append(Paragraph("Network Exposure (Open Ports)", styles["Heading2"]))
        uniq_lines: List[str] = []
        seen: set = set()
        for i in port_issues:
            line = i.evidence or (i.url or i.title)
            if line and line not in seen:
                seen.add(line)
                uniq_lines.append(f"• {line}")
        story.append(_p("\n".join(uniq_lines), body_style))
        story.append(Spacer(1, 0.35 * cm))

    story.append(Paragraph("Findings", styles["Heading2"]))

    if not issues:
        story.append(_p("No issues detected by heuristic checks.", body_style))
    else:
        for idx, i in enumerate(issues, start=1):
            bg = _severity_bg_color(i.severity)
            story.append(_label(i.severity.upper(), bg))
            story.append(_p(f"{i.title} — {i.category}", ParagraphStyle(name="H3", parent=styles["Heading3"], fontSize=12)))
            if i.url:
                story.append(_p(i.url, small_style))
            story.append(_p(i.description, body_style))
            if i.remediation:
                story.append(_p(f"Remediation: {i.remediation}", body_style))
            if i.evidence:
                story.append(_p(f"Evidence: {i.evidence}", small_style))
            if i.reference:
                story.append(_p(f"Ref: {i.reference}", small_style))
            story.append(Spacer(1, 0.3 * cm))

    doc.build(story)
