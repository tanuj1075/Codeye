"""Genuine downloadable PDF (ReportLab), CSV, and JSON forensic report generator."""
from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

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

from app.core.config import REPORTS_DIR

OBSIDIAN = colors.HexColor("#0B0E0D")
SURFACE = colors.HexColor("#141A17")
LIME = colors.HexColor("#4B7A0B")
MINT = colors.HexColor("#247A5E")
MUTED = colors.HexColor("#5B6660")
BORDER = colors.HexColor("#CBD4CE")
CRITICAL = colors.HexColor("#A93232")
WARNING = colors.HexColor("#9C6B14")


def generate_pdf_report(report_data: Dict[str, Any]) -> bytes:
    """Render a professional CODEEYE forensic PDF document from real database records."""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=18 * mm,
        leftMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm,
        title=f"CODEEYE Report {report_data.get('report_code', '')}",
        author="CODEEYE Obsidian Forensic Intelligence Platform",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "CE_Title",
        parent=styles["Heading1"],
        fontName="Helvetica-Bold",
        fontSize=20,
        textColor=OBSIDIAN,
        spaceAfter=4,
    )
    subtitle_style = ParagraphStyle(
        "CE_Subtitle",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=9,
        textColor=MINT,
        spaceAfter=10,
    )
    h2_style = ParagraphStyle(
        "CE_H2",
        parent=styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=12,
        textColor=OBSIDIAN,
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "CE_Body",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=9.5,
        textColor=colors.HexColor("#1D2420"),
        leading=13.5,
    )
    small_style = ParagraphStyle(
        "CE_Small",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=8,
        textColor=MUTED,
        leading=11,
    )

    story: List[Any] = []
    story.append(Paragraph("CODEEYE — OBSIDIAN FORENSIC INTELLIGENCE PLATFORM", subtitle_style))
    story.append(Paragraph(str(report_data.get("title", "Forensic Analysis Report")), title_style))
    story.append(Paragraph("SEE THE CHANGE. UNDERSTAND THE BEHAVIOUR.", small_style))
    story.append(Spacer(1, 6))
    story.append(HRFlowable(width="100%", thickness=1.5, color=LIME))
    story.append(Spacer(1, 8))

    # Metadata block
    meta_rows = [
        ["Report ID", str(report_data.get("report_code", "N/A")), "Generated (UTC)", str(report_data.get("generated_at", datetime.now(timezone.utc).isoformat()))],
        ["Report Type", str(report_data.get("report_type", "Forensic Report")), "Collection Mode", str(report_data.get("collection_mode", "IMPORTED"))],
        ["Application", str(report_data.get("application", "N/A")), "Session / Ref", str(report_data.get("session_code", "N/A"))],
        ["Analyst", str(report_data.get("generated_by", "System")), "Evidence Refs", ", ".join(report_data.get("evidence_refs", [])[:6]) or "None"],
    ]
    meta_tbl = Table(meta_rows, colWidths=[30 * mm, 58 * mm, 32 * mm, 54 * mm])
    meta_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#F0F4F1")),
        ("BACKGROUND", (2, 0), (2, -1), colors.HexColor("#F0F4F1")),
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("FONTNAME", (2, 0), (2, -1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("GRID", (0, 0), (-1, -1), 0.5, BORDER),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    story.append(meta_tbl)
    story.append(Spacer(1, 10))

    # Summary
    story.append(Paragraph("Executive Summary", h2_style))
    story.append(Paragraph(str(report_data.get("summary_text", "No summary provided.")), body_style))

    # BDF Score breakdown if present
    bdf = report_data.get("bdf")
    if isinstance(bdf, dict) and bdf.get("total_score") is not None:
        story.append(Paragraph("Behavioural Drift Fingerprint (BDF) Breakdown", h2_style))
        story.append(Paragraph(
            f"<b>Composite BDF Score: {bdf.get('total_score')} / 100</b> "
            f"(Calculation Version: {bdf.get('calculation_version', 'BDF-v2.4')}). "
            f"Formula: BDF Score = Sum(Dimension Drift × Weight) / 100.",
            body_style,
        ))
        story.append(Spacer(1, 6))
        dim_rows = [["Dimension", "Weight (%)", "Drift (0–100)", "Contribution (pts)"]]
        scores = bdf.get("dimension_scores", {})
        weights = bdf.get("dimension_weights", {})
        contribs = bdf.get("dimension_contributions", {})
        labels = {
            "file_integrity": "File Integrity",
            "persistence": "Startup / Persistence",
            "process": "Process Behaviour",
            "network": "Network Indicators",
            "signature": "Digital Signature",
            "config": "Configuration Changes",
        }
        for key, label in labels.items():
            dim_rows.append([
                label,
                f"{weights.get(key, 0)}%",
                f"{scores.get(key, 0)}",
                f"+{contribs.get(key, 0)}",
            ])
        dim_tbl = Table(dim_rows, colWidths=[68 * mm, 32 * mm, 36 * mm, 38 * mm])
        dim_tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), OBSIDIAN),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8.5),
            ("GRID", (0, 0), (-1, -1), 0.5, BORDER),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F7F9F7")]),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ]))
        story.append(dim_tbl)

    # Findings table
    findings = report_data.get("findings", [])
    if findings:
        story.append(Paragraph(f"Findings & Correlated Evidence ({len(findings)})", h2_style))
        f_rows = [["ID / Rule", "Severity", "Finding & Description", "Evidence"]]
        for f in findings[:25]:
            f_rows.append([
                Paragraph(f"{f.get('rule_code', f.get('finding_code', '-'))}", small_style),
                Paragraph(f"<b>{f.get('severity', 'INFO')}</b>", small_style),
                Paragraph(f"<b>{f.get('title', '')}</b><br/>{str(f.get('description', ''))[:220]}", small_style),
                Paragraph(", ".join(f.get("evidence_refs", [])[:3]) or "-", small_style),
            ])
        f_tbl = Table(f_rows, colWidths=[28 * mm, 22 * mm, 96 * mm, 28 * mm])
        f_tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), OBSIDIAN),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.5, BORDER),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F7F9F7")]),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ]))
        story.append(f_tbl)

    # Analytical Limitations Notice
    story.append(Spacer(1, 14))
    story.append(HRFlowable(width="100%", thickness=0.75, color=BORDER))
    story.append(Spacer(1, 6))
    story.append(Paragraph(
        "<b>Analytical Limitations &amp; Forensic Integrity Notice:</b> "
        "The Behavioural Drift Fingerprint (BDF) score quantifies weighted structural and behavioural divergence "
        "between a declared baseline and an observed artifact set. It is <b>NOT</b> malware probability, a virus "
        "percentage, or conclusive proof of malicious activity. Uploaded artifacts are never executed. "
        "Records labelled <b>DEMO</b> are synthetic academic demonstration data and must never be treated as live "
        "production telemetry. Records labelled <b>VERIFICATION UNAVAILABLE</b> reflect platform limitations where "
        "cryptographic code-signing chains could not be independently validated.",
        small_style,
    ))

    doc.build(story)
    return buffer.getvalue()


def generate_csv_report(report_data: Dict[str, Any]) -> bytes:
    """Export findings/rows in structured CSV format."""
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Report Code", "Report Type", "Generated At (UTC)", "Collection Mode", "Application", "Session"])
    writer.writerow([
        report_data.get("report_code", ""),
        report_data.get("report_type", ""),
        report_data.get("generated_at", ""),
        report_data.get("collection_mode", ""),
        report_data.get("application", ""),
        report_data.get("session_code", ""),
    ])
    writer.writerow([])
    writer.writerow(["Code", "Rule", "Category", "Severity", "Title", "Description", "Evidence Refs", "MITRE Technique"])
    for f in report_data.get("findings", []):
        writer.writerow([
            f.get("finding_code", f.get("alert_code", "")),
            f.get("rule_code", ""),
            f.get("category", ""),
            f.get("severity", ""),
            f.get("title", ""),
            f.get("description", ""),
            ";".join(f.get("evidence_refs", [])),
            f.get("mitre_technique", ""),
        ])
    diffs = report_data.get("differences", [])
    if diffs:
        writer.writerow([])
        writer.writerow(["Dimension", "Change Type", "Item Path", "Severity", "Baseline Hash", "Observed Hash", "Description"])
        for d in diffs:
            writer.writerow([
                d.get("dimension", ""),
                d.get("change_type", ""),
                d.get("item_path", ""),
                d.get("severity", ""),
                d.get("baseline_hash", ""),
                d.get("observed_hash", ""),
                d.get("description", ""),
            ])
    return output.getvalue().encode("utf-8")


def generate_json_report(report_data: Dict[str, Any]) -> bytes:
    return json.dumps(report_data, indent=2, default=str).encode("utf-8")


def save_report_file(report_code: str, fmt: str, content: bytes) -> Path:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    ext = fmt.lower()
    path = (REPORTS_DIR / f"{report_code}.{ext}").resolve()
    if not str(path).startswith(str(REPORTS_DIR.resolve())):
        raise ValueError("Invalid report file path.")
    path.write_bytes(content)
    return path
