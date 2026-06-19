"""
V Hunt — Predictive CVE Exploitation Timeline
Predicts days-to-exploitation for newly published CVEs
based on historical KEV patterns and vulnerability characteristics.
"""
import json
from typing import Dict, List
from core.config import get_db, init_db


# Risk factors that accelerate exploitation
VENDOR_HIGH_RISK = [
    "microsoft", "apache", "cisco", "vmware", "fortinet", "citrix",
    "pulse", "solarwinds", "atlassian", "exchange", "sharepoint",
    "log4j", "spring", "wordpress", "drupal", "joomla"
]

PRODUCT_HIGH_RISK = [
    "rdp", "vpn", "firewall", "exchange", "outlook", "office",
    "chrome", "firefox", "edge", "adobe", "acrobat", "flash",
    "struts", "log4j", "spring", "jenkins", "jira", "confluence"
]


def score_exploitation_risk(cve: Dict) -> Dict:
    """
    Score a CVE's exploitation risk using multiple factors.
    Returns risk score 0-100 and estimated days to exploitation.
    """
    score = 0
    factors = []

    cvss = float(cve.get("cvss_score") or 0)
    severity = (cve.get("severity") or "").upper()
    description = (cve.get("description") or "").lower()
    title = (cve.get("title") or "").lower()
    affected = (cve.get("affected_products") or "").lower()
    exploit_available = cve.get("exploit_available", 0)
    in_wild = cve.get("in_wild", 0)

    combined_text = f"{description} {title} {affected}"

    # CVSS score (0-35 points)
    if cvss >= 9.8:
        score += 35
        factors.append(f"Critical CVSS {cvss}")
    elif cvss >= 9.0:
        score += 28
        factors.append(f"High CVSS {cvss}")
    elif cvss >= 7.5:
        score += 20
        factors.append(f"High CVSS {cvss}")
    elif cvss >= 6.0:
        score += 12
        factors.append(f"Medium CVSS {cvss}")
    else:
        score += 5

    # Attack vector (0-20 points)
    if "network access" in combined_text or "remotely exploitable" in combined_text:
        score += 20
        factors.append("Remote/network exploitable")
    elif "unauthenticated" in combined_text:
        score += 18
        factors.append("No authentication required")
    elif "remote" in combined_text:
        score += 15
        factors.append("Remote exploitable")

    # Vulnerability type (0-20 points)
    vuln_types = {
        "remote code execution": 20,
        "rce": 20,
        "arbitrary code": 18,
        "command injection": 17,
        "sql injection": 12,
        "authentication bypass": 15,
        "privilege escalation": 12,
        "path traversal": 10,
        "buffer overflow": 14,
        "deserialization": 16,
        "xxe": 10,
        "ssrf": 11,
    }
    for vtype, pts in vuln_types.items():
        if vtype in combined_text:
            score += pts
            factors.append(f"Vuln type: {vtype}")
            break

    # High-value target products (0-15 points)
    for product in PRODUCT_HIGH_RISK:
        if product in combined_text:
            score += 15
            factors.append(f"High-value target: {product}")
            break

    for vendor in VENDOR_HIGH_RISK:
        if vendor in combined_text:
            score += 10
            factors.append(f"High-value vendor: {vendor}")
            break

    # Already exploited signals (0-10 points)
    if in_wild:
        score += 10
        factors.append("Already in wild")
    if exploit_available:
        score += 8
        factors.append("Exploit available")

    # Cap at 100
    score = min(100, score)

    # Estimate days to exploitation based on score
    # Based on CISA KEV historical data patterns:
    # - Critical RCE in popular products: 1-7 days
    # - High severity network exploitable: 7-30 days
    # - Medium severity: 30-90 days
    # - Low severity: 90-365 days
    if score >= 85:
        days_min, days_max = 1, 7
        exploitation_window = "IMMINENT (1-7 days)"
        urgency = "CRITICAL"
    elif score >= 70:
        days_min, days_max = 7, 30
        exploitation_window = "SOON (7-30 days)"
        urgency = "HIGH"
    elif score >= 50:
        days_min, days_max = 30, 90
        exploitation_window = "LIKELY (30-90 days)"
        urgency = "MEDIUM"
    elif score >= 30:
        days_min, days_max = 90, 180
        exploitation_window = "POSSIBLE (90-180 days)"
        urgency = "LOW"
    else:
        days_min, days_max = 180, 365
        exploitation_window = "UNLIKELY (180+ days)"
        urgency = "MINIMAL"

    days_estimate = (days_min + days_max) // 2

    return {
        "risk_score": score,
        "urgency": urgency,
        "exploitation_window": exploitation_window,
        "days_estimate": days_estimate,
        "days_min": days_min,
        "days_max": days_max,
        "risk_factors": factors,
        "patch_priority": "IMMEDIATE" if score >= 70 else "THIS_WEEK" if score >= 50 else "THIS_MONTH" if score >= 30 else "ROUTINE",
    }


def predict_exploitation_timeline(days: int = 90, limit: int = 100) -> List[Dict]:
    """
    Predict exploitation timeline for recently published CVEs.
    Returns ranked list by exploitation risk.
    """
    init_db()
    conn = get_db()
    c = conn.cursor()

    # Get recent CVEs not yet in wild
    c.execute("""
        SELECT cve_id, title, description, severity, cvss_score,
               affected_products, exploit_available, in_wild, published, source
        FROM vulnerabilities
        WHERE published >= datetime('now', ?)
        AND cvss_score IS NOT NULL
        ORDER BY cvss_score DESC
        LIMIT 200
    """, (f"-{days} days",))
    cves = [dict(r) for r in c.fetchall()]
    conn.close()

    predictions = []
    for cve in cves:
        risk = score_exploitation_risk(cve)
        predictions.append({
            "cve_id": cve["cve_id"],
            "title": (cve["title"] or cve["cve_id"])[:80],
            "description": (cve["description"] or "")[:200],
            "cvss_score": cve["cvss_score"],
            "severity": cve["severity"],
            "in_wild": bool(cve["in_wild"]),
            "exploit_available": bool(cve["exploit_available"]),
            "published": (cve["published"] or "")[:10],
            **risk,
        })

    # Sort by risk score
    predictions.sort(key=lambda x: x["risk_score"], reverse=True)
    return predictions[:limit]


def get_cve_timeline_stats() -> Dict:
    """Get summary stats for CVE exploitation timeline dashboard."""
    init_db()
    conn = get_db()
    c = conn.cursor()

    # Count by urgency bucket
    c.execute("""
        SELECT
            COUNT(*) as total,
            SUM(CASE WHEN cvss_score >= 9.0 THEN 1 ELSE 0 END) as critical,
            SUM(CASE WHEN cvss_score >= 7.0 AND cvss_score < 9.0 THEN 1 ELSE 0 END) as high,
            SUM(CASE WHEN in_wild=1 THEN 1 ELSE 0 END) as in_wild,
            SUM(CASE WHEN exploit_available=1 THEN 1 ELSE 0 END) as exploitable
        FROM vulnerabilities
        WHERE published >= datetime('now', '-30 days')
    """)
    row = dict(c.fetchone())
    conn.close()
    return row
