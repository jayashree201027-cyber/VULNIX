"""Professional ReportLab PDF security assessment report generator for VULNIX."""

from __future__ import annotations

import io
import re
from typing import Any, Dict, List
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    HRFlowable,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

BRAND_DARK = colors.HexColor("#0d131a")
BRAND_SLATE = colors.HexColor("#1a2430")
BRAND_GREEN = colors.HexColor("#00c86f")
BRAND_CYAN = colors.HexColor("#00a8c6")
BORDER_GRAY = colors.HexColor("#d0d7de")
BG_LIGHT = colors.HexColor("#f6f8fa")
TEXT_MAIN = colors.HexColor("#17202a")
TEXT_MUTED = colors.HexColor("#52606d")

SEVERITY_COLORS = {
    "Critical": colors.HexColor("#dc2626"),
    "High": colors.HexColor("#ea580c"),
    "Medium": colors.HexColor("#ca8a04"),
    "Low": colors.HexColor("#2563eb"),
    "Informational": colors.HexColor("#0284c7"),
}

STATUS_COLORS = {
    "PASS": colors.HexColor("#16a34a"),
    "FAIL": colors.HexColor("#dc2626"),
    "WARNING": colors.HexColor("#d97706"),
    "INFORMATIONAL": colors.HexColor("#0284c7"),
    "ERROR": colors.HexColor("#9333ea"),
}


class PdfGenerationError(Exception):
    """Raised when PDF generation fails safely."""


def _safe_text(value: Any) -> str:
    """Escape XML entities and remove control characters for safe ReportLab Paragraph rendering."""
    raw = str(value if value is not None else "")
    cleaned = CONTROL_RE.sub("", raw)
    return escape(cleaned)


def _score_color(score: int) -> colors.Color:
    if score >= 90:
        return colors.HexColor("#16a34a")
    if score >= 75:
        return colors.HexColor("#0284c7")
    if score >= 50:
        return colors.HexColor("#ca8a04")
    if score >= 25:
        return colors.HexColor("#ea580c")
    return colors.HexColor("#dc2626")


def _draw_header_footer(canvas_obj: Any, doc: Any) -> None:
    """Draw consistent running header and page footer."""
    canvas_obj.saveState()
    width, height = A4
    canvas_obj.setStrokeColor(BORDER_GRAY)
    canvas_obj.setLineWidth(0.5)
    canvas_obj.line(18 * mm, 15 * mm, width - 18 * mm, 15 * mm)
    canvas_obj.setFont("Helvetica", 8)
    canvas_obj.setFillColor(TEXT_MUTED)
    canvas_obj.drawString(
        18 * mm,
        10.5 * mm,
        "VULNIX — Web Security & Vulnerability Assessment Platform (Authorized Educational Use Only)",
    )
    canvas_obj.drawRightString(width - 18 * mm, 10.5 * mm, f"Page {doc.page}")
    canvas_obj.restoreState()


def generate_scan_pdf(scan: Dict[str, Any]) -> bytes:
    """Generate a professionally formatted PDF report for a stored scan and return raw PDF bytes."""
    try:
        buffer = io.BytesIO()
        doc = SimpleDocTemplate(
            buffer,
            pagesize=A4,
            leftMargin=18 * mm,
            rightMargin=18 * mm,
            topMargin=18 * mm,
            bottomMargin=22 * mm,
            title=f"VULNIX Security Report - {scan.get('target_domain', 'Target')}",
            author="VULNIX Security Assessment Platform",
        )

        base_styles = getSampleStyleSheet()
        styles = {
            "brand": ParagraphStyle(
                "VulnixBrand",
                parent=base_styles["Heading1"],
                fontName="Helvetica-Bold",
                fontSize=20,
                textColor=colors.white,
                leading=24,
            ),
            "brand_sub": ParagraphStyle(
                "VulnixBrandSub",
                parent=base_styles["Normal"],
                fontName="Helvetica",
                fontSize=9.5,
                textColor=colors.HexColor("#94a3b8"),
                leading=13,
            ),
            "h2": ParagraphStyle(
                "VulnixH2",
                parent=base_styles["Heading2"],
                fontName="Helvetica-Bold",
                fontSize=12.5,
                textColor=BRAND_DARK,
                spaceBefore=12,
                spaceAfter=6,
            ),
            "body": ParagraphStyle(
                "VulnixBody",
                parent=base_styles["Normal"],
                fontName="Helvetica",
                fontSize=9.2,
                textColor=TEXT_MAIN,
                leading=13,
            ),
            "muted": ParagraphStyle(
                "VulnixMuted",
                parent=base_styles["Normal"],
                fontName="Helvetica",
                fontSize=8.5,
                textColor=TEXT_MUTED,
                leading=12,
            ),
            "cell_bold": ParagraphStyle(
                "VulnixCellBold",
                parent=base_styles["Normal"],
                fontName="Helvetica-Bold",
                fontSize=9,
                textColor=TEXT_MAIN,
                leading=12,
            ),
        }

        elements: List[Any] = []
        score = int(scan.get("score", 0))
        risk_level = str(scan.get("risk_level", "Unknown"))
        metadata = scan.get("metadata", {}) or {}
        findings = scan.get("findings", []) or []

        # 1. Branded Header Banner
        banner_table = Table(
            [
                [
                    Paragraph(
                        "VULNIX <font color='#00c86f'>//</font> SECURITY ASSESSMENT REPORT",
                        styles["brand"],
                    ),
                    Paragraph(
                        f"<b><font size='18' color='#00c86f'>{score}/100</font></b><br/>"
                        f"<font size='9' color='#e2e8f0'>{_safe_text(risk_level)} Risk Posture</font>",
                        ParagraphStyle(
                            "ScoreHdr",
                            parent=styles["body"],
                            alignment=2,
                            textColor=colors.white,
                        ),
                    ),
                ],
                [
                    Paragraph(
                        "Passive-First Web Configuration, TLS & HTTP Security Analysis",
                        styles["brand_sub"],
                    ),
                    Paragraph(
                        f"Report ID: #{int(scan.get('id', 0))}",
                        ParagraphStyle(
                            "IdHdr",
                            parent=styles["brand_sub"],
                            alignment=2,
                        ),
                    ),
                ],
            ],
            colWidths=[122 * mm, 52 * mm],
        )
        banner_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, -1), BRAND_DARK),
                    ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 12),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 12),
                    ("TOPPADDING", (0, 0), (-1, 0), 12),
                    ("BOTTOMPADDING", (0, 1), (-1, 1), 12),
                ]
            )
        )
        elements.append(banner_table)
        elements.append(Spacer(1, 8))

        # 2. Scan Summary Details
        elements.append(Paragraph("1. Scan Summary", styles["h2"]))
        summary_rows = [
            [
                Paragraph("<b>Target URL</b>", styles["cell_bold"]),
                Paragraph(_safe_text(scan.get("target_url")), styles["body"]),
                Paragraph("<b>Scan Date</b>", styles["cell_bold"]),
                Paragraph(_safe_text(scan.get("scan_timestamp")), styles["body"]),
            ],
            [
                Paragraph("<b>Target Domain</b>", styles["cell_bold"]),
                Paragraph(_safe_text(scan.get("target_domain")), styles["body"]),
                Paragraph("<b>Scan Duration</b>", styles["cell_bold"]),
                Paragraph(f"{float(scan.get('scan_duration', 0)):.2f} seconds", styles["body"]),
            ],
            [
                Paragraph("<b>Scan Status</b>", styles["cell_bold"]),
                Paragraph(_safe_text(scan.get("scan_status")), styles["body"]),
                Paragraph("<b>Security Score</b>", styles["cell_bold"]),
                Paragraph(
                    f"<b><font color='{_score_color(score).hexval()}'>{score}/100 ({_safe_text(risk_level)})</font></b>",
                    styles["body"],
                ),
            ],
        ]
        if metadata.get("final_url"):
            summary_rows.append(
                [
                    Paragraph("<b>Final URL</b>", styles["cell_bold"]),
                    Paragraph(_safe_text(metadata.get("final_url")), styles["body"]),
                    Paragraph("<b>TLS / HTTP Status</b>", styles["cell_bold"]),
                    Paragraph(
                        _safe_text(
                            f"HTTP {metadata.get('http_status_code', 'N/A')} | {metadata.get('tls_version', 'Plain HTTP')}"
                        ),
                        styles["body"],
                    ),
                ]
            )

        summary_table = Table(summary_rows, colWidths=[28 * mm, 64 * mm, 30 * mm, 52 * mm])
        summary_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (0, -1), BG_LIGHT),
                    ("BACKGROUND", (2, 0), (2, -1), BG_LIGHT),
                    ("GRID", (0, 0), (-1, -1), 0.5, BORDER_GRAY),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 6),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                    ("TOPPADDING", (0, 0), (-1, -1), 5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        elements.append(summary_table)

        # 3. Vulnerability & Check Summary
        elements.append(Paragraph("2. Vulnerability & Check Summary", styles["h2"]))
        counts_table = Table(
            [
                ["Passed", "Warnings", "Failed", "Critical", "High", "Medium", "Low"],
                [
                    str(scan.get("passed_count", 0)),
                    str(scan.get("warning_count", 0)),
                    str(scan.get("failed_count", 0)),
                    str(scan.get("critical_count", 0)),
                    str(scan.get("high_count", 0)),
                    str(scan.get("medium_count", 0)),
                    str(scan.get("low_count", 0)),
                ],
            ],
            colWidths=[24.8 * mm] * 7,
        )
        counts_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), BRAND_SLATE),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTNAME", (0, 1), (-1, 1), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 9),
                    ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                    ("GRID", (0, 0), (-1, -1), 0.5, BORDER_GRAY),
                    ("TOPPADDING", (0, 0), (-1, -1), 6),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ]
            )
        )
        elements.append(counts_table)
        elements.append(Spacer(1, 6))
        if metadata.get("score_explanation"):
            elements.append(
                Paragraph(
                    f"<b>Scoring Methodology:</b> {_safe_text(metadata['score_explanation'])}",
                    styles["muted"],
                )
            )

        # Separate non-passing findings vs passed/informational checks
        actionable_findings = [
            f for f in findings if str(f.get("status", "")).upper() in ("FAIL", "WARNING", "ERROR")
        ]
        passed_findings = [f for f in findings if str(f.get("status", "")).upper() == "PASS"]
        info_findings = [
            f for f in findings if str(f.get("status", "")).upper() == "INFORMATIONAL"
        ]

        # 4. Detailed Findings
        elements.append(Paragraph("3. Detailed Findings & Recommendations", styles["h2"]))
        if not actionable_findings:
            elements.append(
                Paragraph(
                    "No failed checks or warnings were identified during this passive assessment.",
                    styles["body"],
                )
            )
        else:
            for idx, finding in enumerate(actionable_findings, start=1):
                sev = str(finding.get("severity", "Informational"))
                st = str(finding.get("status", "INFORMATIONAL")).upper()
                sev_hex = SEVERITY_COLORS.get(sev, TEXT_MAIN).hexval()
                st_hex = STATUS_COLORS.get(st, TEXT_MAIN).hexval()

                card_rows = [
                    [
                        Paragraph(
                            f"<b>{idx}. {_safe_text(finding.get('name'))}</b> "
                            f"<font color='#52606d'>[{_safe_text(finding.get('category'))}]</font>",
                            styles["cell_bold"],
                        ),
                        Paragraph(
                            f"<b><font color='{sev_hex}'>{_safe_text(sev)}</font> | "
                            f"<font color='{st_hex}'>{_safe_text(st)}</font></b>",
                            ParagraphStyle("FindingBadge", parent=styles["body"], alignment=2),
                        ),
                    ],
                    [
                        Paragraph(
                            f"<b>Description:</b> {_safe_text(finding.get('description'))}<br/>"
                            f"<b>Evidence:</b> {_safe_text(finding.get('evidence'))}<br/>"
                            f"<b>Security Risk:</b> {_safe_text(finding.get('risk'))}<br/>"
                            f"<b>Recommendation:</b> {_safe_text(finding.get('recommendation'))}",
                            styles["body"],
                        ),
                        "",
                    ],
                ]
                card = Table(card_rows, colWidths=[124 * mm, 50 * mm])
                card.setStyle(
                    TableStyle(
                        [
                            ("SPAN", (0, 1), (1, 1)),
                            ("BACKGROUND", (0, 0), (-1, 0), BG_LIGHT),
                            ("BOX", (0, 0), (-1, -1), 0.6, BORDER_GRAY),
                            ("LINEBELOW", (0, 0), (-1, 0), 0.5, BORDER_GRAY),
                            ("LEFTPADDING", (0, 0), (-1, -1), 7),
                            ("RIGHTPADDING", (0, 0), (-1, -1), 7),
                            ("TOPPADDING", (0, 0), (-1, -1), 5),
                            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                        ]
                    )
                )
                elements.append(card)
                elements.append(Spacer(1, 6))

        # 5. Passed & Informational Checks
        elements.append(Paragraph("4. Passed Security Checks", styles["h2"]))
        if not passed_findings:
            elements.append(Paragraph("No checks recorded as PASS in this scan.", styles["muted"]))
        else:
            pass_rows = [["Check Name", "Category", "Observed Evidence"]]
            for pf in passed_findings:
                pass_rows.append(
                    [
                        Paragraph(f"<b>{_safe_text(pf.get('name'))}</b>", styles["body"]),
                        Paragraph(_safe_text(pf.get("category")), styles["body"]),
                        Paragraph(_safe_text(pf.get("evidence")), styles["body"]),
                    ]
                )
            pass_table = Table(pass_rows, colWidths=[48 * mm, 34 * mm, 92 * mm], repeatRows=1)
            pass_table.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#14532d")),
                        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                        ("FONTSIZE", (0, 0), (-1, 0), 9),
                        ("GRID", (0, 0), (-1, -1), 0.5, BORDER_GRAY),
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                        ("LEFTPADDING", (0, 0), (-1, -1), 6),
                        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                        ("TOPPADDING", (0, 0), (-1, -1), 4),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                    ]
                )
            )
            elements.append(pass_table)

        if info_findings:
            elements.append(Paragraph("5. Informational Observations", styles["h2"]))
            info_rows = [["Check Name", "Details / Evidence"]]
            for inf in info_findings:
                info_rows.append(
                    [
                        Paragraph(f"<b>{_safe_text(inf.get('name'))}</b>", styles["body"]),
                        Paragraph(_safe_text(inf.get("evidence")), styles["body"]),
                    ]
                )
            info_table = Table(info_rows, colWidths=[54 * mm, 120 * mm], repeatRows=1)
            info_table.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), BRAND_SLATE),
                        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                        ("FONTSIZE", (0, 0), (-1, 0), 9),
                        ("GRID", (0, 0), (-1, -1), 0.5, BORDER_GRAY),
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                        ("LEFTPADDING", (0, 0), (-1, -1), 6),
                        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                        ("TOPPADDING", (0, 0), (-1, -1), 4),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                    ]
                )
            )
            elements.append(info_table)

        # 6. Security Disclaimer
        elements.append(Spacer(1, 10))
        elements.append(HRFlowable(width="100%", thickness=0.6, color=BORDER_GRAY))
        elements.append(Spacer(1, 6))
        elements.append(
            Paragraph(
                "<b>Educational & Authorization Disclaimer:</b> This report was generated by VULNIX using "
                "non-intrusive, passive-first HTTP, header, TLS, and robots.txt checks. VULNIX does not "
                "perform exploitation, brute-force attacks, crawling, or vulnerability verification against "
                "CVE databases. Use this tool strictly on websites you own or have explicit written "
                "authorization to assess.",
                styles["muted"],
            )
        )

        doc.build(elements, onFirstPage=_draw_header_footer, onLaterPages=_draw_header_footer)
        return buffer.getvalue()
    except Exception as exc:
        raise PdfGenerationError("Unable to generate PDF report safely.") from exc
