"""Executive Security, Business Risk & ISO 27001 Compliance PDF Report Generator (ReportLab)."""

from __future__ import annotations

import io
from datetime import datetime, timezone

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


def _risk_color(sev: str):
    return {
        "Critical": colors.HexColor("#e11d48"),
        "High": colors.HexColor("#ea580c"),
        "Medium": colors.HexColor("#d97706"),
        "Low": colors.HexColor("#2563eb"),
        "Compliant": colors.HexColor("#059669"),
        "Partial": colors.HexColor("#d97706"),
        "Non-Compliant": colors.HexColor("#e11d48"),
    }.get(sev, colors.HexColor("#334155"))


def build_executive_pdf(dashboard_data: dict, findings: list[dict], controls: list[dict], remediations: list[dict]) -> bytes:
    """Build a multi-section executive PDF report and return raw PDF bytes."""
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=16 * mm,
        bottomMargin=16 * mm,
        title="CyberSentinel GRC Executive Report",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "CS_Title",
        parent=styles["Heading1"],
        fontSize=20,
        leading=24,
        textColor=colors.HexColor("#1e293b"),
        spaceAfter=4,
    )
    subtitle_style = ParagraphStyle(
        "CS_Subtitle",
        parent=styles["Normal"],
        fontSize=10,
        leading=14,
        textColor=colors.HexColor("#475569"),
        spaceAfter=10,
    )
    section_style = ParagraphStyle(
        "CS_Section",
        parent=styles["Heading2"],
        fontSize=13,
        leading=17,
        textColor=colors.HexColor("#0f766e"),
        spaceBefore=10,
        spaceAfter=6,
    )
    cell_style = ParagraphStyle(
        "CS_Cell",
        parent=styles["Normal"],
        fontSize=8.2,
        leading=10.5,
        textColor=colors.HexColor("#1e293b"),
    )

    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    story = [
        Paragraph("CyberSentinel GRC — Unified Risk & Compliance Report", title_style),
        Paragraph(
            f"Generated: {now_utc} | Framework: ISO/IEC 27001:2022 | "
            f"Disclaimer: Combines Measured Scan Evidence & Clearly Labeled Lab Simulations.",
            subtitle_style,
        ),
    ]

    summary = dashboard_data["kpis"]
    kpi_rows = [
        ["Registered Assets", "Critical Findings", "High-Risk Assets", "Overall Risk Score", "ISO 27001 Compliance", "Open Remediations"],
        [
            str(summary["total_assets"]),
            str(summary["critical_vulnerabilities"]),
            str(summary["high_risk_assets"]),
            f"{summary['overall_risk_score']}/100",
            f"{summary['compliance_percentage']}%",
            str(summary["open_remediations"]),
        ],
    ]
    kpi_tbl = Table(kpi_rows, colWidths=[29 * mm] * 6)
    kpi_tbl.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e7f2ed")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.HexColor("#115e59")),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, 0), 8),
            ("BACKGROUND", (0, 1), (-1, 1), colors.HexColor("#fdfaf3")),
            ("FONTNAME", (0, 1), (-1, 1), "Helvetica-Bold"),
            ("FONTSIZE", (0, 1), (-1, 1), 12),
            ("TEXTCOLOR", (1, 1), (1, 1), colors.HexColor("#e11d48")),
            ("TEXTCOLOR", (3, 1), (3, 1), colors.HexColor("#ea580c")),
            ("TEXTCOLOR", (4, 1), (4, 1), colors.HexColor("#059669")),
            ("ALIGN", (0, 0), (-1, -1), "CENTER"),
            ("BOX", (0, 0), (-1, -1), 0.75, colors.HexColor("#cbd5e1")),
            ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ])
    )
    story.extend([kpi_tbl, Spacer(1, 8)])

    story.append(Paragraph("1. Integrated Security Findings & Business Risk Narratives", section_style))
    f_rows = [[
        Paragraph("<b>Asset & Provenance</b>", cell_style),
        Paragraph("<b>Vulnerability & Source</b>", cell_style),
        Paragraph("<b>Risk / Status</b>", cell_style),
        Paragraph("<b>Business Risk & ISO Narrative</b>", cell_style),
    ]]
    for f in findings[:16]:
        prov = "LIVE SCAN" if f["evidence_type"] == "ACTUAL_SCAN_EVIDENCE" else "LAB SAMPLE"
        controls_txt = ", ".join(f.get("control_codes", [])) or "A.8.8"
        f_rows.append([
            Paragraph(f"<b>{f['asset_name']}</b><br/><font color='#64748b'>{prov}</font>", cell_style),
            Paragraph(f"<b>{f['title']}</b><br/>{f['scanner_source']} ({f['cve_or_cwe']})", cell_style),
            Paragraph(f"<b>{f['severity']}</b> (Score {f['residual_risk_score']})<br/>{f['status']}<br/>ISO: {controls_txt}", cell_style),
            Paragraph(f.get("business_narrative", ""), cell_style),
        ])
    f_tbl = Table(f_rows, colWidths=[34 * mm, 44 * mm, 31 * mm, 69 * mm], repeatRows=1)
    f_tbl.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#ede9fe")),
            ("GRID", (0, 0), (-1, -1), 0.45, colors.HexColor("#cbd5e1")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.HexColor("#ffffff"), colors.HexColor("#fbfaf6")]),
        ])
    )
    story.extend([f_tbl, Spacer(1, 8)])

    story.append(Paragraph("2. ISO/IEC 27001:2022 Annex A Compliance Matrix", section_style))
    c_rows = [["Code", "Domain", "Control Title", "Open", "Verified", "Status"]]
    for c in controls:
        c_rows.append([
            c["control_code"],
            c["domain"],
            c["title"][:44],
            str(c["open_findings"]),
            str(c["verified_findings"]),
            c["status"],
        ])
    c_tbl = Table(c_rows, colWidths=[18 * mm, 28 * mm, 76 * mm, 14 * mm, 17 * mm, 25 * mm], repeatRows=1)
    c_style = [
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e0f2fe")),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("GRID", (0, 0), (-1, -1), 0.45, colors.HexColor("#cbd5e1")),
        ("ALIGN", (3, 1), (4, -1), "CENTER"),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]
    for idx, c in enumerate(controls, start=1):
        c_style.append(("TEXTCOLOR", (5, idx), (5, idx), _risk_color(c["status"])))
        c_style.append(("FONTNAME", (5, idx), (5, idx), "Helvetica-Bold"))
    c_tbl.setStyle(TableStyle(c_style))
    story.extend([c_tbl, Spacer(1, 8)])

    story.append(Paragraph("3. Active Remediation & Verification Summary", section_style))
    r_rows = [["Task Title", "Owner", "Priority", "Due Date", "Status"]]
    for r in remediations[:12]:
        r_rows.append([r["title"][:56], r["assigned_to"], r["priority"], r["due_date"], r["status"]])
    r_tbl = Table(r_rows, colWidths=[78 * mm, 35 * mm, 23 * mm, 22 * mm, 20 * mm], repeatRows=1)
    r_tbl.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#fef3c7")),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.45, colors.HexColor("#cbd5e1")),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ])
    )
    story.append(r_tbl)

    doc.build(story)
    return buf.getvalue()
