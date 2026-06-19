"""
V Hunt — Target Organization Monitor
Matches collected IOCs against monitored org assets and sends alerts.
"""
import json
import ipaddress
import re
import os
from typing import Dict, List, Optional
from pathlib import Path

try:
    import yaml
except ImportError:
    yaml = None

TARGETS_FILE = Path(__file__).parent.parent / "config" / "targets.yaml"


def load_targets() -> Dict:
    """Load target organizations from targets.yaml."""
    if not TARGETS_FILE.exists():
        return {"organizations": [], "alerts": {}}
    if yaml is None:
        # Fallback: parse manually or return empty
        return {"organizations": [], "alerts": {}}
    with open(TARGETS_FILE) as f:
        return yaml.safe_load(f) or {"organizations": [], "alerts": {}}


def _ip_in_range(ip: str, cidr: str) -> bool:
    """Check if IP is in CIDR range."""
    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_network(cidr, strict=False)
    except Exception:
        return False


def match_ioc_to_orgs(ioc: Dict, orgs: List[Dict]) -> List[Dict]:
    """
    Check if an IOC matches any monitored organization.
    Returns list of matches with org name and match type.
    """
    matches = []
    value = (ioc.get("value") or "").lower()
    ioc_type = (ioc.get("type") or "").lower()

    for org in orgs:
        org_name = org.get("name", "Unknown")
        matched = False
        match_type = ""

        # Domain match
        for domain in org.get("domains", []):
            domain_lower = domain.lower()
            if ioc_type in ("domain", "url"):
                if domain_lower in value or value.endswith(f".{domain_lower}"):
                    matched = True
                    match_type = f"domain match: {domain}"
                    break

        # IP range match
        if not matched and ioc_type == "ip":
            for cidr in org.get("ip_ranges", []):
                if cidr and _ip_in_range(value, cidr):
                    matched = True
                    match_type = f"IP in range: {cidr}"
                    break

        # Email match
        if not matched and ioc_type in ("email", "url", "domain"):
            for email in org.get("emails", []):
                if email.lower() in value:
                    matched = True
                    match_type = f"email match: {email}"
                    break

        # Keyword match in value or tags
        if not matched:
            tags_str = json.dumps(ioc.get("tags", [])).lower()
            raw_str = (ioc.get("raw_data") or "").lower()
            search_str = f"{value} {tags_str} {raw_str}"
            for keyword in org.get("keywords", []):
                if keyword.lower() in search_str:
                    matched = True
                    match_type = f"keyword match: {keyword}"
                    break

        if matched:
            matches.append({
                "org_name": org_name,
                "match_type": match_type,
                "alert_threshold": org.get("alert_threshold", "MEDIUM"),
                "sector": org.get("sector", ""),
            })

    return matches


def check_new_iocs(hours: int = 24) -> List[Dict]:
    """
    Check recently collected IOCs against all monitored orgs.
    Returns list of new matches.
    """
    from core.config import get_db, init_db
    init_db()

    targets = load_targets()
    orgs = targets.get("organizations", [])
    if not orgs:
        return []

    conn = get_db()
    c = conn.cursor()

    # Get recent IOCs not yet checked
    c.execute("""
        SELECT value, type, source, confidence, malware_family, tags, raw_data, created_at
        FROM iocs
        WHERE created_at >= datetime('now', ?)
        ORDER BY created_at DESC
        LIMIT 5000
    """, (f"-{hours} hours",))
    iocs = [dict(r) for r in c.fetchall()]

    new_matches = []
    for ioc in iocs:
        matches = match_ioc_to_orgs(ioc, orgs)
        for match in matches:
            # Check if already alerted
            c.execute("""
                SELECT id FROM monitor_alerts
                WHERE org_name=? AND ioc_value=?
                LIMIT 1
            """, (match["org_name"], ioc["value"]))
            if c.fetchone():
                continue

            # Determine severity
            confidence = ioc.get("confidence", 50)
            malware = ioc.get("malware_family", "")
            if confidence >= 90 or malware:
                severity = "CRITICAL"
            elif confidence >= 70:
                severity = "HIGH"
            elif confidence >= 50:
                severity = "MEDIUM"
            else:
                severity = "LOW"

            alert = {
                "org_name": match["org_name"],
                "ioc_value": ioc["value"],
                "ioc_type": ioc["type"],
                "ioc_source": ioc["source"],
                "match_type": match["match_type"],
                "severity": severity,
                "malware_family": malware,
                "description": f"IOC {ioc['value']} ({ioc['type']}) from {ioc['source']} matched {match['org_name']} via {match['match_type']}",
            }

            # Store alert
            c.execute("""
                INSERT INTO monitor_alerts
                (org_name, ioc_value, ioc_type, ioc_source, match_type, severity, malware_family, description)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                alert["org_name"], alert["ioc_value"], alert["ioc_type"],
                alert["ioc_source"], alert["match_type"], alert["severity"],
                alert["malware_family"], alert["description"],
            ))
            alert["id"] = c.lastrowid
            new_matches.append(alert)

    conn.commit()
    conn.close()
    return new_matches


def send_telegram_alert(message: str, bot_token: str, chat_id: str) -> bool:
    """Send alert via Telegram bot."""
    try:
        import requests
        url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
        r = requests.post(url, json={
            "chat_id": chat_id,
            "text": message,
            "parse_mode": "HTML",
        }, timeout=10)
        return r.status_code == 200
    except Exception as e:
        print(f"Telegram error: {e}")
        return False


def send_slack_alert(message: str, webhook_url: str) -> bool:
    """Send alert via Slack webhook."""
    try:
        import requests
        r = requests.post(webhook_url, json={"text": message}, timeout=10)
        return r.status_code == 200
    except Exception as e:
        print(f"Slack error: {e}")
        return False


def format_telegram_message(alerts: List[Dict], org_name: str) -> str:
    """Format alerts as Telegram message."""
    critical = [a for a in alerts if a["severity"] == "CRITICAL"]
    high = [a for a in alerts if a["severity"] == "HIGH"]
    others = [a for a in alerts if a["severity"] not in ("CRITICAL", "HIGH")]

    lines = [
        f"🚨 <b>V Hunt Alert — {org_name}</b>",
        f"📊 {len(alerts)} new IOC matches detected\n",
    ]

    if critical:
        lines.append(f"🔴 <b>CRITICAL ({len(critical)})</b>")
        for a in critical[:3]:
            lines.append(f"  • {a['ioc_type'].upper()}: <code>{a['ioc_value'][:50]}</code>")
            if a["malware_family"]:
                lines.append(f"    Malware: {a['malware_family']}")
            lines.append(f"    Source: {a['ioc_source']} | {a['match_type']}")

    if high:
        lines.append(f"\n🟠 <b>HIGH ({len(high)})</b>")
        for a in high[:3]:
            lines.append(f"  • {a['ioc_type'].upper()}: <code>{a['ioc_value'][:50]}</code>")
            lines.append(f"    Source: {a['ioc_source']}")

    if others:
        lines.append(f"\n🟡 {len(others)} additional MEDIUM/LOW alerts")

    lines.append(f"\n🔗 View all: http://localhost:5000/monitor")
    return "\n".join(lines)


def send_alerts(alerts: List[Dict]) -> int:
    """Send alerts via configured channels."""
    if not alerts:
        return 0

    targets = load_targets()
    alert_cfg = targets.get("alerts", {})
    sent = 0

    # Group by org
    by_org = {}
    for alert in alerts:
        org = alert["org_name"]
        by_org.setdefault(org, []).append(alert)

    for org_name, org_alerts in by_org.items():
        # Telegram
        tg = alert_cfg.get("telegram", {})
        if tg.get("enabled") and tg.get("bot_token") and tg.get("chat_id"):
            msg = format_telegram_message(org_alerts, org_name)
            if send_telegram_alert(msg, tg["bot_token"], tg["chat_id"]):
                sent += 1

        # Slack
        sl = alert_cfg.get("slack", {})
        if sl.get("enabled") and sl.get("webhook_url"):
            msg = f"V Hunt Alert — {org_name}: {len(org_alerts)} new IOC matches. Severities: " + \
                  ", ".join(set(a["severity"] for a in org_alerts))
            if send_slack_alert(msg, sl["webhook_url"]):
                sent += 1

    # Mark as notified
    if sent > 0:
        from core.config import get_db
        conn = get_db()
        c = conn.cursor()
        ids = [a["id"] for a in alerts if "id" in a]
        if ids:
            c.executemany("UPDATE monitor_alerts SET notified=1 WHERE id=?", [(i,) for i in ids])
        conn.commit()
        conn.close()

    return sent


def get_alert_summary(days: int = 7) -> Dict:
    """Get summary of recent alerts for dashboard."""
    from core.config import get_db, init_db
    init_db()
    conn = get_db()
    c = conn.cursor()

    c.execute("""
        SELECT org_name, severity, COUNT(*) as count
        FROM monitor_alerts
        WHERE created_at >= datetime('now', ?)
        GROUP BY org_name, severity
        ORDER BY count DESC
    """, (f"-{days} days",))
    rows = [dict(r) for r in c.fetchall()]

    c.execute("""
        SELECT * FROM monitor_alerts
        WHERE created_at >= datetime('now', ?)
        ORDER BY created_at DESC LIMIT 20
    """, (f"-{days} days",))
    recent = [dict(r) for r in c.fetchall()]

    c.execute("SELECT COUNT(*) FROM monitor_alerts WHERE notified=0")
    unread = c.fetchone()[0]

    conn.close()
    return {
        "summary": rows,
        "recent": recent,
        "unread": unread,
        "days": days,
    }
