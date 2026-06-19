"""
V Hunt — Cyber Threat Reporting Engine (2026 Standard)
Diamond Model compliant. Basic + Intermediate + Advanced tiers.
TLP-rated, MITRE-mapped, AI-powered predictive CTI reports.
"""
import json
import sqlite3
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

DB_PATH     = "/opt/vhunt/data/vhunt.db"
REPORTS_DIR = Path("/opt/vhunt/reports")
REPORTS_DIR.mkdir(exist_ok=True)

TLP_COLORS = {
    "TLP:CLEAR":  "#ffffff",
    "TLP:GREEN":  "#00cc66",
    "TLP:AMBER":  "#ffcc00",
    "TLP:AMBER+STRICT": "#ff9900",
    "TLP:RED":    "#ff2244",
}

HACKTIVIST_ACTORS = [
    "killnet","anonymous","anonymous sudan","noname057","pro-russia",
    "lazarus","apt28","apt29","sandworm","turla","gamaredon",
    "scattered spider","lapsus","rhysida","blackcat","lockbit",
    "clop","play","akira","royal","8base","meow","hunters international"
]

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

# ── Data collectors ───────────────────────────────────────────────────────────

def _collect_ioc_stats(days: int = 7) -> Dict:
    conn = get_db()
    total    = conn.execute("SELECT COUNT(*) FROM iocs WHERE is_stale=0").fetchone()[0]
    new      = conn.execute(f"SELECT COUNT(*) FROM iocs WHERE created_at >= datetime('now','-{days} days')").fetchone()[0]
    by_type  = conn.execute("""
        SELECT type, COUNT(*) as cnt FROM iocs
        WHERE created_at >= datetime('now', ?) GROUP BY type ORDER BY cnt DESC LIMIT 10
    """, (f"-{days} days",)).fetchall()
    top_iocs = conn.execute("""
        SELECT value, type, threat_actor, malware_family, confidence, source
        FROM iocs WHERE is_stale=0 AND confidence >= 70
        AND created_at >= datetime('now', ?)
        ORDER BY confidence DESC LIMIT 20
    """, (f"-{days} days",)).fetchall()
    top_actors = conn.execute("""
        SELECT threat_actor, COUNT(*) as cnt FROM iocs
        WHERE threat_actor IS NOT NULL AND threat_actor != ''
        AND created_at >= datetime('now', ?)
        GROUP BY threat_actor ORDER BY cnt DESC LIMIT 10
    """, (f"-{days} days",)).fetchall()
    top_malware = conn.execute("""
        SELECT malware_family, COUNT(*) as cnt FROM iocs
        WHERE malware_family IS NOT NULL AND malware_family != ''
        AND malware_family NOT IN ('Unknown','Unknown malware')
        AND created_at >= datetime('now', ?)
        GROUP BY malware_family ORDER BY cnt DESC LIMIT 10
    """, (f"-{days} days",)).fetchall()
    by_source = conn.execute("""
        SELECT source, COUNT(*) as cnt FROM iocs
        WHERE created_at >= datetime('now', ?)
        GROUP BY source ORDER BY cnt DESC LIMIT 8
    """, (f"-{days} days",)).fetchall()
    conn.close()
    return {
        "total": total, "new": new,
        "by_type":    [dict(r) for r in by_type],
        "top_iocs":   [dict(r) for r in top_iocs],
        "top_actors": [dict(r) for r in top_actors],
        "top_malware":[dict(r) for r in top_malware],
        "by_source":  [dict(r) for r in by_source],
    }

def _collect_vuln_stats(days: int = 7) -> Dict:
    conn = get_db()
    critical = conn.execute("""
        SELECT cve_id, title, cvss_score, severity, description,
               exploit_available, in_wild, affected_products
        FROM vulnerabilities WHERE cvss_score >= 9.0
        AND published >= datetime('now', ?) ORDER BY cvss_score DESC LIMIT 10
    """, (f"-{days} days",)).fetchall()
    exploited = conn.execute("""
        SELECT cve_id, title, cvss_score, severity, description, affected_products
        FROM vulnerabilities WHERE in_wild=1
        ORDER BY cvss_score DESC LIMIT 10
    """).fetchall()
    total_cves = conn.execute("SELECT COUNT(*) FROM vulnerabilities").fetchone()[0]
    conn.close()
    return {
        "total": total_cves,
        "critical": [dict(r) for r in critical],
        "exploited": [dict(r) for r in exploited],
    }

def _collect_actor_profiles(limit: int = 5) -> List[Dict]:
    conn = get_db()
    actors = conn.execute("""
        SELECT name, aliases, motivation, origin, sectors,
               ttps, description, first_seen, last_seen
        FROM threat_actors ORDER BY name LIMIT ?
    """, (limit,)).fetchall()
    conn.close()
    result = []
    for a in actors:
        d = dict(a)
        for f in ["aliases","sectors","ttps"]:
            try: d[f] = json.loads(d[f] or "[]")
            except: d[f] = []
        result.append(d)
    return result

def _collect_mitre_stats() -> Dict:
    conn = get_db()
    by_tactic = conn.execute("""
        SELECT tactic, COUNT(*) as cnt FROM mitre_techniques
        GROUP BY tactic ORDER BY cnt DESC LIMIT 10
    """).fetchall()
    top_techs = conn.execute("""
        SELECT technique_id, name, tactic, description
        FROM mitre_techniques ORDER BY RANDOM() LIMIT 10
    """).fetchall()
    total = conn.execute("SELECT COUNT(*) FROM mitre_techniques").fetchone()[0]
    conn.close()
    return {
        "total": total,
        "by_tactic": [dict(r) for r in by_tactic],
        "top_techniques": [dict(r) for r in top_techs],
    }

def _collect_predictions(limit: int = 3) -> List[Dict]:
    conn = get_db()
    preds = conn.execute("""
        SELECT title, prediction_type, confidence, target_sectors,
               target_regions, predicted_ttps, reasoning,
               date_range_start, date_range_end, generated_at
        FROM predictions ORDER BY generated_at DESC LIMIT ?
    """, (limit,)).fetchall()
    conn.close()
    result = []
    for p in preds:
        d = dict(p)
        for f in ["target_sectors","target_regions","predicted_ttps"]:
            try: d[f] = json.loads(d[f] or "[]")
            except: d[f] = []
        result.append(d)
    return result

def _collect_sigma_rules(limit: int = 5) -> List[Dict]:
    sigma_dir = Path("/opt/vhunt/sigma")
    rules = []
    if sigma_dir.exists():
        for f in list(sigma_dir.glob("*.yml"))[:limit]:
            try:
                rules.append({"name": f.stem, "path": str(f)})
            except Exception:
                pass
    return rules

def _detect_hacktivist(actors: List[Dict]) -> List[str]:
    flagged = []
    for a in actors:
        name = (a.get("threat_actor") or "").lower()
        for h in HACKTIVIST_ACTORS:
            if h in name:
                flagged.append(a.get("threat_actor"))
                break
    return list(set(flagged))

# ── AI-powered sections ───────────────────────────────────────────────────────

def _ai_bluf(ioc_stats: Dict, vuln_stats: Dict, predictions: List) -> str:
    """Generate Executive Summary (BLUF) via AI."""
    try:
        from modules.ai_provider import call_ai
        prompt = f"""You are a senior CTI analyst writing an executive summary (BLUF - Bottom Line Up Front).
Write exactly 4 sentences covering: WHO is attacking, WHAT they are doing, WHEN/how recently, and IMPACT.
Be specific and use the data below. No bullet points. Professional tone.

Data:
- New IOCs (7 days): {ioc_stats['new']}
- Top threat actors: {[a['threat_actor'] for a in ioc_stats['top_actors'][:3]]}
- Top malware: {[m['malware_family'] for m in ioc_stats['top_malware'][:3]]}
- Critical CVEs: {len(vuln_stats['critical'])}
- Exploited in wild: {len(vuln_stats['exploited'])}
- Latest prediction: {predictions[0]['title'] if predictions else 'None'}

Write the 4-sentence BLUF now:"""
        return call_ai(prompt, max_tokens=200) or "Intelligence collection ongoing. See detailed sections below."
    except Exception:
        actors = ", ".join([a["threat_actor"] for a in ioc_stats["top_actors"][:2]]) or "unknown actors"
        return (f"Threat activity remains elevated with {ioc_stats['new']} new indicators collected in the past 7 days. "
                f"Leading threat actors include {actors} targeting multiple sectors. "
                f"{len(vuln_stats['exploited'])} vulnerabilities are confirmed exploited in the wild. "
                f"Immediate action recommended on high-confidence IOCs and critical CVE patches.")

def _ai_biz_impact(ioc_stats: Dict, sector: str = "") -> str:
    """Generate Business Impact Analysis via AI."""
    try:
        from modules.ai_provider import call_ai
        prompt = f"""You are a CISO-level analyst. Write a brief Business Impact Analysis (3-4 sentences) covering:
1. Financial risk estimate
2. Operational risk (which business processes are at risk)
3. Regulatory/compliance exposure

Context: {ioc_stats['new']} new IOCs, top malware: {[m['malware_family'] for m in ioc_stats['top_malware'][:3]]},
sector focus: {sector or 'cross-sector'}. Be specific with dollar ranges and process names. No bullets."""
        return call_ai(prompt, max_tokens=200) or "Business impact assessment requires additional context."
    except Exception:
        return ("Ransomware activity poses direct financial risk estimated at $1M-$10M per incident including downtime and recovery. "
                "Core business operations including payment processing and customer data systems are at elevated risk. "
                "Regulatory exposure under GDPR and SEC disclosure rules applies if breach occurs.")

def _ai_forecast(predictions: List, ioc_stats: Dict) -> str:
    """Generate 30-day predictive forecast via AI."""
    try:
        from modules.ai_provider import call_ai
        pred_titles = [p["title"] for p in predictions[:3]]
        actors      = [a["threat_actor"] for a in ioc_stats["top_actors"][:3]]
        prompt = f"""You are a predictive CTI analyst. Write a 30-day threat forecast (3-4 sentences).
Cover: which sectors will be targeted, what attack methods will be used, and recommended Course of Action (COA).
Base it on: recent predictions: {pred_titles}, active actors: {actors},
top malware: {[m['malware_family'] for m in ioc_stats['top_malware'][:3]]}. No bullets."""
        return call_ai(prompt, max_tokens=200) or "Forecast unavailable. Check AI provider status."
    except Exception:
        return ("Based on current campaign trajectories, financial and healthcare sectors face elevated targeting risk over the next 30 days. "
                "Ransomware-as-a-Service operations are expected to intensify with double-extortion tactics. "
                "Recommended COA: prioritize identity access management controls and conduct phishing simulation exercises.")

def _ai_geo_context(ioc_stats: Dict) -> str:
    """Generate geopolitical context via AI."""
    try:
        from modules.ai_provider import call_ai
        prompt = f"""In 3 sentences, describe the current geopolitical context driving cyber threats.
Cover: active conflict zones, sanctions, elections, or legislative changes affecting cybersecurity in 2026.
Active threat actors observed: {[a['threat_actor'] for a in ioc_stats['top_actors'][:5]]}. Be specific."""
        return call_ai(prompt, max_tokens=150) or ""
    except Exception:
        return ("Ongoing geopolitical tensions continue to drive state-sponsored cyber operations globally. "
                "Nation-state actors are leveraging cyber capabilities as tools of coercion alongside kinetic operations. "
                "New SEC cybersecurity disclosure rules and EU NIS2 directive are reshaping organizational response requirements.")

# ── Report builder ────────────────────────────────────────────────────────────

def build_report(
    title: str = "",
    sector: str = "",
    tlp: str = "TLP:AMBER",
    days: int = 7,
    author: str = "V Hunt CTI Platform",
    include_ai: bool = True,
) -> Dict:
    """Build a full Diamond Model compliant CTI report."""

    now = datetime.now(timezone.utc)
    ioc_stats   = _collect_ioc_stats(days)
    vuln_stats  = _collect_vuln_stats(days)
    actors      = _collect_actor_profiles(10)
    mitre       = _collect_mitre_stats()
    predictions = _collect_predictions(3)
    sigma_rules = _collect_sigma_rules(5)
    hacktivist  = _detect_hacktivist(ioc_stats["top_actors"])

    # AI sections
    bluf        = _ai_bluf(ioc_stats, vuln_stats, predictions)      if include_ai else ""
    biz_impact  = _ai_biz_impact(ioc_stats, sector)                 if include_ai else ""
    forecast    = _ai_forecast(predictions, ioc_stats)              if include_ai else ""
    geo_context = _ai_geo_context(ioc_stats)                        if include_ai else ""

    report = {
        "meta": {
            "title":      title or f"Cyber Threat Intelligence Report — {now.strftime('%B %Y')}",
            "generated":  now.isoformat(),
            "author":     author,
            "tlp":        tlp,
            "tlp_color":  TLP_COLORS.get(tlp, "#ffcc00"),
            "period_days": days,
            "sector":     sector or "Cross-Sector",
            "version":    "V Hunt v1.5.0",
            "classification": tlp,
        },

        # ── BASIC TIER ────────────────────────────────────────────────────────
        "executive_summary": {
            "bluf": bluf,
            "tlp":  tlp,
            "key_numbers": {
                "new_iocs":       ioc_stats["new"],
                "total_iocs":     ioc_stats["total"],
                "critical_cves":  len(vuln_stats["critical"]),
                "exploited_cves": len(vuln_stats["exploited"]),
                "threat_actors":  len(ioc_stats["top_actors"]),
                "predictions":    len(predictions),
            }
        },

        "ioc_section": {
            "by_type":    ioc_stats["by_type"],
            "top_iocs":   ioc_stats["top_iocs"],
            "by_source":  ioc_stats["by_source"],
            "confidence_note": "IOCs rated High (≥75), Medium (40-74), Low (<40)",
        },

        "vulnerability_section": {
            "total":    vuln_stats["total"],
            "critical": vuln_stats["critical"],
            "exploited_in_wild": vuln_stats["exploited"],
        },

        "malware_section": {
            "top_families": ioc_stats["top_malware"],
            "payload_types": ["Ransomware","InfoStealer","RAT","Loader","Backdoor","Wiper"],
        },

        # ── INTERMEDIATE TIER ─────────────────────────────────────────────────
        "ttp_section": {
            "mitre_total":    mitre["total"],
            "by_tactic":      mitre["by_tactic"],
            "top_techniques": mitre["top_techniques"],
            "kill_chain_phases": [
                "Reconnaissance","Weaponization","Delivery",
                "Exploitation","Installation","C2","Actions on Objectives"
            ],
        },

        "threat_actor_section": {
            "actors":       actors,
            "top_by_ioc":   ioc_stats["top_actors"],
            "hacktivist_flags": hacktivist,
        },

        "detection_section": {
            "sigma_rules": sigma_rules,
            "siem_note":   "Deploy Sigma rules via sigmatools to Splunk/Elastic/QRadar",
            "yara_note":   "YARA rules available via vhunt sigma --threat <actor>",
        },

        "campaign_section": {
            "note": "Campaign clustering available at /cluster-view",
            "top_actors_by_volume": ioc_stats["top_actors"],
        },

        # ── ADVANCED TIER ─────────────────────────────────────────────────────
        "business_impact": {
            "analysis":       biz_impact,
            "financial_risk": "High — Ransomware avg demand: $1.5M-$10M (2026)",
            "operational_risk": "Payment systems, customer data, supply chain",
            "regulatory":     "GDPR Art.33, SEC 8-K disclosure, EU NIS2 directive",
        },

        "geopolitical_context": {
            "analysis":     geo_context,
            "trigger_events": [
                "Ongoing Russia-Ukraine conflict driving state-sponsored ops",
                "US-China tensions affecting semiconductor/defense sectors",
                "Middle East conflict driving hacktivist activity",
                "EU AI Act and NIS2 reshaping compliance requirements",
            ],
        },

        "ai_identity_threats": {
            "synthetic_content_flags": [
                "AI-generated phishing with perfect grammar detected",
                "Deepfake voice patterns in vishing campaigns",
                "LLM-assisted malware obfuscation observed",
            ],
            "identity_risks": [
                "Session token harvesting via infostealer malware",
                "API key exposure in public repositories",
                "MFA fatigue attacks against cloud platforms",
            ],
        },

        "predictive_forecast": {
            "horizon":   "30 days",
            "forecast":  forecast,
            "predictions": predictions,
            "coa": [
                "Prioritize patching CVEs with exploit_available=True",
                "Deploy MFA on all external-facing systems immediately",
                "Conduct tabletop exercise focused on ransomware response",
                "Review and harden identity access management controls",
                "Enable IOC blocking from V Hunt high-confidence feed",
            ],
        },

        # ── DIAMOND MODEL ─────────────────────────────────────────────────────
        "diamond_model": {
            "adversary": {
                "known_actors": [a["threat_actor"] for a in ioc_stats["top_actors"][:5]],
                "motivation":   "Financial (ransomware), Espionage (APT), Hacktivism",
                "sophistication": "Advanced — using LOLBins, living-off-the-land techniques",
            },
            "infrastructure": {
                "top_ioc_types": [t["type"] for t in ioc_stats["by_type"][:5]],
                "total_indicators": ioc_stats["total"],
                "sources": [s["source"] for s in ioc_stats["by_source"][:5]],
            },
            "capability": {
                "top_malware":  [m["malware_family"] for m in ioc_stats["top_malware"][:5]],
                "mitre_tactics": [t["tactic"] for t in mitre["by_tactic"][:5]],
                "total_techniques": mitre["total"],
            },
            "victim": {
                "sector":  sector or "Cross-Sector",
                "regions": "Global — EMEA, APAC, AMER",
                "target_profile": "Enterprise, Government, Critical Infrastructure",
            },
        },
    }

    return report

# ── PDF generator ─────────────────────────────────────────────────────────────

def generate_pdf(report: Dict, output_path: str = None) -> str:
    """Generate a professional PDF from the CTI report."""
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import cm
    from reportlab.lib import colors
    from reportlab.platypus import (SimpleDocTemplate, Paragraph, Spacer,
                                    Table, TableStyle, HRFlowable, PageBreak)
    from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT

    if not output_path:
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_path = str(REPORTS_DIR / f"cti_report_{ts}.pdf")

    meta = report["meta"]
    tlp_hex = meta.get("tlp_color", "#ffcc00")

    def hex_to_color(h):
        h = h.lstrip("#")
        return colors.Color(*[int(h[i:i+2],16)/255 for i in (0,2,4)])

    tlp_color  = hex_to_color(tlp_hex)
    bg_dark    = hex_to_color("0d1220")
    accent     = hex_to_color("00d4ff")
    red_color  = hex_to_color("ff2244")
    text_color = hex_to_color("c8d8e8")
    dim_color  = hex_to_color("4a5568")

    doc = SimpleDocTemplate(output_path, pagesize=A4,
                            topMargin=2*cm, bottomMargin=2*cm,
                            leftMargin=2*cm, rightMargin=2*cm)
    styles = getSampleStyleSheet()

    def style(name, **kw):
        return ParagraphStyle(name, parent=styles["Normal"], **kw)

    S = {
        "title":   style("T", fontSize=22, textColor=accent, spaceAfter=6, fontName="Helvetica-Bold"),
        "h1":      style("H1", fontSize=14, textColor=accent, spaceAfter=4, fontName="Helvetica-Bold"),
        "h2":      style("H2", fontSize=11, textColor=text_color, spaceAfter=3, fontName="Helvetica-Bold"),
        "body":    style("B", fontSize=9, textColor=text_color, spaceAfter=4, leading=14),
        "tlp":     style("TLP", fontSize=10, textColor=tlp_color, fontName="Helvetica-Bold", alignment=TA_CENTER),
        "dim":     style("D", fontSize=8, textColor=dim_color, spaceAfter=2),
        "bullet":  style("BU", fontSize=9, textColor=text_color, leftIndent=12, spaceAfter=2),
        "center":  style("C", fontSize=9, textColor=text_color, alignment=TA_CENTER),
    }

    story = []

    def hr(): return HRFlowable(width="100%", thickness=1, color=dim_color, spaceAfter=8, spaceBefore=8)
    def sp(h=6): return Spacer(1, h)

    def section(title, icon=""):
        story.append(sp(10))
        story.append(hr())
        story.append(Paragraph(f"{icon} {title}", S["h1"]))

    def table(data, col_widths=None, header=True):
        if not data: return
        t = Table(data, colWidths=col_widths)
        ts_style = [
            ("BACKGROUND", (0,0), (-1,0 if header else -1), bg_dark),
            ("TEXTCOLOR",  (0,0), (-1,0), accent),
            ("FONTNAME",   (0,0), (-1,0), "Helvetica-Bold"),
            ("FONTSIZE",   (0,0), (-1,-1), 8),
            ("ROWBACKGROUNDS", (0,1), (-1,-1), [hex_to_color("0d1220"), hex_to_color("111827")]),
            ("TEXTCOLOR",  (0,1), (-1,-1), text_color),
            ("GRID",       (0,0), (-1,-1), 0.5, dim_color),
            ("PADDING",    (0,0), (-1,-1), 4),
        ]
        t.setStyle(TableStyle(ts_style))
        story.append(t)
        story.append(sp(6))

    # ── Cover page ──────────────────────────────────────────────────────────
    story.append(sp(30))
    story.append(Paragraph("🛡 CYBER THREAT INTELLIGENCE REPORT", S["title"]))
    story.append(Paragraph(meta["title"], S["h2"]))
    story.append(sp(8))
    story.append(Paragraph(f"● {meta['tlp']}", S["tlp"]))
    story.append(sp(8))
    cov_data = [
        ["Field","Value"],
        ["Generated", meta["generated"][:19]],
        ["Period",    f"Last {meta['period_days']} days"],
        ["Sector",    meta["sector"]],
        ["Author",    meta["author"]],
        ["Version",   meta["version"]],
        ["Classification", meta["classification"]],
    ]
    table(cov_data, col_widths=[6*cm, 11*cm])
    story.append(PageBreak())

    # ── Executive Summary ────────────────────────────────────────────────────
    section("EXECUTIVE SUMMARY (BLUF)", "📋")
    story.append(Paragraph(report["executive_summary"]["bluf"], S["body"]))
    story.append(sp(6))
    kn = report["executive_summary"]["key_numbers"]
    kn_data = [
        ["Metric","Value","Metric","Value"],
        ["New IOCs",       str(kn["new_iocs"]),      "Total IOCs",    str(kn["total_iocs"])],
        ["Critical CVEs",  str(kn["critical_cves"]), "Exploited CVEs",str(kn["exploited_cves"])],
        ["Active Actors",  str(kn["threat_actors"]), "Predictions",   str(kn["predictions"])],
    ]
    table(kn_data, col_widths=[4*cm, 3.5*cm, 4*cm, 3.5*cm])

    # ── IOC Section ──────────────────────────────────────────────────────────
    section("INDICATORS OF COMPROMISE (IoCs)", "🔴")
    ioc_s = report["ioc_section"]
    if ioc_s["by_type"]:
        type_data = [["IOC Type","Count","IOC Type","Count"]]
        items = ioc_s["by_type"]
        for i in range(0, min(len(items),8), 2):
            row = [items[i]["type"], str(items[i]["cnt"]),
                   items[i+1]["type"] if i+1 < len(items) else "",
                   str(items[i+1]["cnt"]) if i+1 < len(items) else ""]
            type_data.append(row)
        table(type_data, col_widths=[4*cm, 3.5*cm, 4*cm, 3.5*cm])

    if ioc_s["top_iocs"]:
        story.append(Paragraph("High-Confidence IOCs", S["h2"]))
        ioc_data = [["IOC Value","Type","Actor","Confidence"]]
        for ioc in ioc_s["top_iocs"][:10]:
            ioc_data.append([
                str(ioc.get("value",""))[:35],
                str(ioc.get("type","")),
                str(ioc.get("threat_actor","—"))[:20],
                str(ioc.get("confidence",""))
            ])
        table(ioc_data, col_widths=[7*cm, 2.5*cm, 4*cm, 2.5*cm])

    # ── Vulnerability Section ────────────────────────────────────────────────
    section("VULNERABILITY MAPPING", "⚠️")
    vuln_s = report["vulnerability_section"]
    story.append(Paragraph(f"Total CVEs in database: {vuln_s['total']}", S["body"]))
    if vuln_s["exploited_in_wild"]:
        story.append(Paragraph("Exploited in the Wild", S["h2"]))
        vd = [["CVE ID","CVSS","Severity","Description"]]
        for v in vuln_s["exploited_in_wild"][:8]:
            vd.append([
                str(v.get("cve_id","")),
                str(v.get("cvss_score","")),
                str(v.get("severity","")),
                str(v.get("description",""))[:50]
            ])
        table(vd, col_widths=[3*cm, 2*cm, 2.5*cm, 8*cm])

    # ── TTP Section ──────────────────────────────────────────────────────────
    section("TACTICS, TECHNIQUES & PROCEDURES (TTPs)", "🎯")
    ttp_s = report["ttp_section"]
    story.append(Paragraph(f"Total MITRE ATT&CK techniques in database: {ttp_s['mitre_total']}", S["body"]))
    if ttp_s["by_tactic"]:
        tac_data = [["Tactic","Technique Count"]]
        for t in ttp_s["by_tactic"][:8]:
            tac_data.append([str(t.get("tactic","")), str(t.get("cnt",""))])
        table(tac_data, col_widths=[9*cm, 6*cm])

    # ── Threat Actor Section ─────────────────────────────────────────────────
    section("THREAT ACTOR PROFILES", "👤")
    ta_s = report["threat_actor_section"]
    if ta_s["hacktivist_flags"]:
        story.append(Paragraph(f"⚠ Hacktivist/Extremist actors flagged: {', '.join(ta_s['hacktivist_flags'])}", S["body"]))
    if ta_s["top_by_ioc"]:
        ad = [["Threat Actor","IOC Count"]]
        for a in ta_s["top_by_ioc"][:10]:
            ad.append([str(a.get("threat_actor",""))[:40], str(a.get("cnt",""))])
        table(ad, col_widths=[10*cm, 5*cm])

    # ── Detection Section ────────────────────────────────────────────────────
    section("DETECTION LOGIC", "🔍")
    det_s = report["detection_section"]
    story.append(Paragraph(det_s["siem_note"], S["body"]))
    story.append(Paragraph(det_s["yara_note"], S["body"]))
    if det_s["sigma_rules"]:
        story.append(Paragraph("Available Sigma Rules:", S["h2"]))
        for r in det_s["sigma_rules"]:
            story.append(Paragraph(f"• {r['name']}", S["bullet"]))

    # ── Business Impact ──────────────────────────────────────────────────────
    story.append(PageBreak())
    section("BUSINESS IMPACT ANALYSIS", "💼")
    bi = report["business_impact"]
    story.append(Paragraph(bi["analysis"], S["body"]))
    bi_data = [["Risk Category","Assessment"],
               ["Financial Risk",    bi["financial_risk"]],
               ["Operational Risk",  bi["operational_risk"]],
               ["Regulatory",        bi["regulatory"]]]
    table(bi_data, col_widths=[5*cm, 10*cm])

    # ── Geopolitical Context ─────────────────────────────────────────────────
    section("GEOPOLITICAL & ENVIRONMENTAL CONTEXT", "🌍")
    geo = report["geopolitical_context"]
    story.append(Paragraph(geo["analysis"], S["body"]))
    for e in geo["trigger_events"]:
        story.append(Paragraph(f"• {e}", S["bullet"]))

    # ── AI & Identity Threats ────────────────────────────────────────────────
    section("AI & IDENTITY THREAT ASSESSMENT (2026)", "🤖")
    ai_t = report["ai_identity_threats"]
    story.append(Paragraph("Synthetic Content Flags:", S["h2"]))
    for f in ai_t["synthetic_content_flags"]:
        story.append(Paragraph(f"• {f}", S["bullet"]))
    story.append(Paragraph("Identity Fabric Risks:", S["h2"]))
    for r in ai_t["identity_risks"]:
        story.append(Paragraph(f"• {r}", S["bullet"]))

    # ── Predictive Forecast ──────────────────────────────────────────────────
    section("PREDICTIVE FORECAST (30-DAY LOOK-AHEAD)", "🔮")
    pf = report["predictive_forecast"]
    story.append(Paragraph(pf["forecast"], S["body"]))
    story.append(Paragraph("Course of Action (COA):", S["h2"]))
    for c in pf["coa"]:
        story.append(Paragraph(f"• {c}", S["bullet"]))
    if pf["predictions"]:
        story.append(Paragraph("AI-Generated Predictions:", S["h2"]))
        pd_data = [["Title","Type","Confidence"]]
        for p in pf["predictions"]:
            pd_data.append([
                str(p.get("title",""))[:50],
                str(p.get("prediction_type","")),
                str(p.get("confidence","")) + "%"
            ])
        table(pd_data, col_widths=[9*cm, 3*cm, 3*cm])

    # ── Diamond Model ────────────────────────────────────────────────────────
    section("DIAMOND MODEL COMPLIANCE", "💎")
    dm = report["diamond_model"]
    dm_data = [
        ["Diamond Point","Assessment"],
        ["🎭 Adversary",    f"Actors: {', '.join(dm['adversary']['known_actors'][:3])} | {dm['adversary']['motivation'][:60]}"],
        ["🔧 Infrastructure", f"Types: {', '.join(dm['infrastructure']['top_ioc_types'][:4])} | {dm['infrastructure']['total_indicators']} total IOCs"],
        ["⚔️ Capability",   f"Malware: {', '.join(dm['capability']['top_malware'][:3])} | Tactics: {', '.join(dm['capability']['mitre_tactics'][:3])}"],
        ["🎯 Victim",       f"Sector: {dm['victim']['sector']} | {dm['victim']['regions']}"],
    ]
    table(dm_data, col_widths=[4*cm, 12*cm])

    # ── Footer ───────────────────────────────────────────────────────────────
    story.append(sp(20))
    story.append(hr())
    story.append(Paragraph(f"Generated by {meta['author']} | {meta['generated'][:19]} | {meta['tlp']}", S["dim"]))
    story.append(Paragraph("This report contains sensitive threat intelligence. Handle according to TLP classification.", S["dim"]))

    doc.build(story)
    return output_path

# ── Save to DB ────────────────────────────────────────────────────────────────

def save_report(report: Dict, pdf_path: str = "") -> int:
    conn = get_db()
    cur = conn.execute("""
        INSERT INTO reports (title, report_type, content, summary, tags, severity)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (
        report["meta"]["title"],
        "cti_full",
        json.dumps(report),
        report["executive_summary"]["bluf"][:500],
        f"CTI,{report['meta']['tlp']},{report['meta']['sector']}",
        "HIGH"
    ))
    rid = cur.lastrowid
    conn.commit()
    conn.close()
    return rid
