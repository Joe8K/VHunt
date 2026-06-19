"""
V Hunt — Weekly Brief PDF Generator
Generates executive-ready PDF reports from collected intelligence.
"""
import json
from datetime import datetime
from pathlib import Path
from typing import Dict, List

REPORTS_DIR = Path("/opt/vhunt/reports")
REPORTS_DIR.mkdir(exist_ok=True)

def generate_weekly_pdf(output_path: str = None) -> str:
    """Generate a weekly threat intelligence brief as PDF."""
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import cm
    from reportlab.lib import colors
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable
    from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT
    from core.config import get_db, init_db

    init_db()
    conn = get_db()
    c = conn.cursor()

    # Gather data
    c.execute("SELECT COUNT(*) FROM iocs")
    total_iocs = c.fetchone()[0]

    c.execute("SELECT COUNT(*) FROM iocs WHERE created_at >= datetime('now','-7 days')")
    new_iocs = c.fetchone()[0]

    c.execute("SELECT COUNT(*) FROM vulnerabilities WHERE in_wild=1")
    in_wild = c.fetchone()[0]

    c.execute("SELECT COUNT(*) FROM vulnerabilities WHERE cvss_score >= 9.0 AND published >= datetime('now','-7 days')")
    critical_cves = c.fetchone()[0]

    c.execute("""SELECT malware_family, COUNT(*) as cnt FROM iocs
                 WHERE malware_family != '' AND malware_family IS NOT NULL
                 AND malware_family NOT IN ('Unknown malware','Unknown')
                 AND created_at >= datetime('now','-7 days')
                 GROUP BY malware_family ORDER BY cnt DESC LIMIT 8""")
    top_malware = c.fetchall()

    c.execute("""SELECT cve_id, cvss_score, severity, description
                 FROM vulnerabilities WHERE cvss_score >= 9.0
                 AND published >= datetime('now','-7 days')
                 ORDER BY cvss_score DESC LIMIT 8""")
    top_cves = c.fetchall()

    c.execute("""SELECT title, confidence, prediction_type
                 FROM predictions ORDER BY generated_at DESC LIMIT 5""")
    predictions = c.fetchall()

    c.execute("""SELECT title, summary, source FROM news_feed
                 ORDER BY fetched_at DESC LIMIT 8""")
    news = c.fetchall()

    c.execute("SELECT COUNT(*) FROM threat_actors")
    actor_count = c.fetchone()[0]

    c.execute("SELECT COUNT(*) FROM campaigns")
    campaign_count = c.fetchone()[0]

    conn.close()

    # Output path
    if not output_path:
        ts = datetime.now().strftime("%Y%m%d")
        output_path = str(REPORTS_DIR / f"vhunt_weekly_brief_{ts}.pdf")

    # Colors
    DARK_BG    = colors.HexColor("#0a0e1a")
    ACCENT     = colors.HexColor("#00d4ff")
    RED        = colors.HexColor("#dc2626")
    ORANGE     = colors.HexColor("#e85d04")
    GREEN      = colors.HexColor("#22c55e")
    TEXT       = colors.HexColor("#e0e6f0")
    DIM        = colors.HexColor("#8899aa")
    BORDER     = colors.HexColor("#1a2535")
    PURPLE     = colors.HexColor("#7c3aed")

    doc = SimpleDocTemplate(
        output_path, pagesize=A4,
        leftMargin=2*cm, rightMargin=2*cm,
        topMargin=2*cm, bottomMargin=2*cm
    )

    styles = getSampleStyleSheet()
    story = []

    # Custom styles
    title_style = ParagraphStyle("title", fontSize=24, textColor=ACCENT,
                                  spaceAfter=4, fontName="Helvetica-Bold", alignment=TA_CENTER)
    subtitle_style = ParagraphStyle("subtitle", fontSize=11, textColor=DIM,
                                     spaceAfter=2, fontName="Helvetica", alignment=TA_CENTER)
    section_style = ParagraphStyle("section", fontSize=14, textColor=ACCENT,
                                    spaceAfter=8, spaceBefore=16, fontName="Helvetica-Bold")
    body_style = ParagraphStyle("body", fontSize=9, textColor=TEXT,
                                 spaceAfter=4, fontName="Helvetica", leading=14)
    small_style = ParagraphStyle("small", fontSize=8, textColor=DIM,
                                  spaceAfter=2, fontName="Helvetica")
    red_style = ParagraphStyle("red", fontSize=9, textColor=RED,
                                spaceAfter=2, fontName="Helvetica-Bold")

    # ── HEADER ──
    story.append(Spacer(1, 0.3*cm))
    story.append(Paragraph("V HUNT", title_style))
    story.append(Paragraph("CYBER THREAT INTELLIGENCE FUSION &amp; PREDICTION PLATFORM", subtitle_style))
    story.append(Paragraph(f"Weekly Threat Intelligence Brief — {datetime.now().strftime('%B %d, %Y')}", subtitle_style))
    story.append(HRFlowable(width="100%", thickness=1, color=ACCENT, spaceAfter=16))

    # ── EXECUTIVE SUMMARY STATS ──
    story.append(Paragraph("Executive Summary", section_style))

    stats_data = [
        ["METRIC", "VALUE", "STATUS"],
        ["Total IOCs in Database", f"{total_iocs:,}", "ACTIVE"],
        ["New IOCs This Week", f"{new_iocs:,}", "↑ COLLECTING"],
        ["Critical CVEs (CVSS ≥9.0)", str(critical_cves), "PATCH NOW" if critical_cves > 0 else "CLEAR"],
        ["CVEs Exploited in Wild", str(in_wild), "HIGH RISK" if in_wild > 100 else "MONITOR"],
        ["Threat Actors Tracked", str(actor_count), "MONITORING"],
        ["Active Campaigns", str(campaign_count), "TRACKING"],
    ]

    stats_table = Table(stats_data, colWidths=[8*cm, 4*cm, 4*cm])
    stats_table.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (-1,0), ACCENT),
        ("TEXTCOLOR", (0,0), (-1,0), DARK_BG),
        ("FONTNAME", (0,0), (-1,0), "Helvetica-Bold"),
        ("FONTSIZE", (0,0), (-1,0), 9),
        ("BACKGROUND", (0,1), (-1,-1), colors.HexColor("#0d1321")),
        ("TEXTCOLOR", (0,1), (-1,-1), TEXT),
        ("FONTNAME", (0,1), (-1,-1), "Helvetica"),
        ("FONTSIZE", (0,1), (-1,-1), 9),
        ("ROWBACKGROUNDS", (0,1), (-1,-1), [colors.HexColor("#0d1321"), colors.HexColor("#111827")]),
        ("GRID", (0,0), (-1,-1), 0.5, BORDER),
        ("ALIGN", (1,0), (-1,-1), "CENTER"),
        ("VALIGN", (0,0), (-1,-1), "MIDDLE"),
        ("TOPPADDING", (0,0), (-1,-1), 6),
        ("BOTTOMPADDING", (0,0), (-1,-1), 6),
        # Color status column
        ("TEXTCOLOR", (2,2), (2,2), RED),
        ("TEXTCOLOR", (2,3), (2,3), RED if critical_cves > 0 else GREEN),
    ]))
    story.append(stats_table)
    story.append(Spacer(1, 0.5*cm))

    # ── TOP MALWARE FAMILIES ──
    if top_malware:
        story.append(Paragraph("Top Active Malware Families (Last 7 Days)", section_style))
        mal_data = [["MALWARE FAMILY", "IOC COUNT", "THREAT LEVEL"]]
        for mal, cnt in top_malware:
            level = "CRITICAL" if cnt > 500 else "HIGH" if cnt > 100 else "MEDIUM"
            mal_data.append([mal, str(cnt), level])
        mal_table = Table(mal_data, colWidths=[8*cm, 4*cm, 4*cm])
        mal_table.setStyle(TableStyle([
            ("BACKGROUND", (0,0), (-1,0), PURPLE),
            ("TEXTCOLOR", (0,0), (-1,0), TEXT),
            ("FONTNAME", (0,0), (-1,0), "Helvetica-Bold"),
            ("FONTSIZE", (0,0), (-1,-1), 9),
            ("BACKGROUND", (0,1), (-1,-1), colors.HexColor("#0d1321")),
            ("TEXTCOLOR", (0,1), (-1,-1), TEXT),
            ("ROWBACKGROUNDS", (0,1), (-1,-1), [colors.HexColor("#0d1321"), colors.HexColor("#111827")]),
            ("GRID", (0,0), (-1,-1), 0.5, BORDER),
            ("ALIGN", (1,0), (-1,-1), "CENTER"),
            ("VALIGN", (0,0), (-1,-1), "MIDDLE"),
            ("TOPPADDING", (0,0), (-1,-1), 6),
            ("BOTTOMPADDING", (0,0), (-1,-1), 6),
        ]))
        story.append(mal_table)
        story.append(Spacer(1, 0.5*cm))

    # ── CRITICAL CVEs ──
    if top_cves:
        story.append(Paragraph("Critical CVEs Requiring Immediate Attention", section_style))
        cve_data = [["CVE ID", "CVSS", "SEVERITY", "DESCRIPTION"]]
        for cve_id, cvss, severity, desc in top_cves:
            cve_data.append([
                cve_id,
                str(cvss or "?"),
                severity or "?",
                (desc or "")[:60] + "..." if len(desc or "") > 60 else (desc or "")
            ])
        cve_table = Table(cve_data, colWidths=[4*cm, 2*cm, 2.5*cm, 7.5*cm])
        cve_table.setStyle(TableStyle([
            ("BACKGROUND", (0,0), (-1,0), RED),
            ("TEXTCOLOR", (0,0), (-1,0), TEXT),
            ("FONTNAME", (0,0), (-1,0), "Helvetica-Bold"),
            ("FONTSIZE", (0,0), (-1,-1), 8),
            ("BACKGROUND", (0,1), (-1,-1), colors.HexColor("#0d1321")),
            ("TEXTCOLOR", (0,1), (-1,-1), TEXT),
            ("ROWBACKGROUNDS", (0,1), (-1,-1), [colors.HexColor("#0d1321"), colors.HexColor("#111827")]),
            ("GRID", (0,0), (-1,-1), 0.5, BORDER),
            ("ALIGN", (1,0), (2,-1), "CENTER"),
            ("VALIGN", (0,0), (-1,-1), "MIDDLE"),
            ("TOPPADDING", (0,0), (-1,-1), 5),
            ("BOTTOMPADDING", (0,0), (-1,-1), 5),
        ]))
        story.append(cve_table)
        story.append(Spacer(1, 0.5*cm))

    # ── AI PREDICTIONS ──
    if predictions:
        story.append(Paragraph("AI-Generated Attack Predictions", section_style))
        for title, confidence, pred_type in predictions:
            level_color = RED if pred_type == "CRITICAL" else ORANGE if pred_type == "HIGH" else TEXT
            story.append(Paragraph(
                f'<font color="#00d4ff">►</font> <b>{title[:80]}</b> '
                f'<font color="#8899aa">[{pred_type} | Confidence: {confidence}%]</font>',
                body_style
            ))
        story.append(Spacer(1, 0.5*cm))

    # ── THREAT NEWS ──
    if news:
        story.append(Paragraph("Key Threat Intelligence Headlines", section_style))
        for title, summary, source in news:
            story.append(Paragraph(
                f'<font color="#00d4ff">[{source}]</font> <b>{title[:80]}</b>',
                body_style
            ))
            if summary:
                story.append(Paragraph((summary or "")[:120] + "...", small_style))
        story.append(Spacer(1, 0.5*cm))

    # ── FOOTER ──
    story.append(HRFlowable(width="100%", thickness=1, color=BORDER, spaceBefore=16))
    story.append(Paragraph(
        f"Generated by V Hunt CTI Platform v1.5.0 | {datetime.now().strftime('%Y-%m-%d %H:%M')} UTC | TLP:WHITE",
        ParagraphStyle("footer", fontSize=8, textColor=DIM, alignment=TA_CENTER)
    ))

    doc.build(story)
    return output_path
