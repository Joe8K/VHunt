"""
V Hunt — AbuseIPDB Enrichment Module
Enriches IP IOCs with community abuse scores from AbuseIPDB.
"""
import os
import json
import sqlite3
import requests
from datetime import datetime
from typing import Dict, Optional

API_KEY = os.getenv("ABUSEIPDB_API_KEY", "")
BASE_URL = "https://api.abuseipdb.com/api/v2"

def _get_db():
    return sqlite3.connect("/opt/vhunt/data/vhunt.db")

def check_ip(ip: str, max_age_days: int = 90, verbose: bool = True) -> Dict:
    """Query AbuseIPDB for a single IP."""
    if not API_KEY:
        return {"error": "ABUSEIPDB_API_KEY not set in .env"}

    try:
        resp = requests.get(
            f"{BASE_URL}/check",
            headers={"Key": API_KEY, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": max_age_days, "verbose": verbose},
            timeout=10
        )
        if resp.status_code == 200:
            data = resp.json().get("data", {})
            return {
                "ip":                  data.get("ipAddress"),
                "abuse_score":         data.get("abuseConfidenceScore", 0),
                "total_reports":       data.get("totalReports", 0),
                "last_reported":       data.get("lastReportedAt"),
                "country":             data.get("countryCode"),
                "isp":                 data.get("isp"),
                "usage_type":          data.get("usageType"),
                "domain":              data.get("domain"),
                "is_tor":              data.get("isTor", False),
                "is_public":           data.get("isPublic", True),
                "num_distinct_users":  data.get("numDistinctUsers", 0),
                "hostnames":           data.get("hostnames", []),
                "error": None
            }
        elif resp.status_code == 429:
            return {"error": "Rate limit reached (1000/day on free tier)"}
        elif resp.status_code == 422:
            return {"error": f"Invalid IP address: {ip}"}
        else:
            return {"error": f"API error {resp.status_code}: {resp.text[:100]}"}
    except Exception as e:
        return {"error": str(e)}

def enrich_ioc(ioc_id: int) -> Dict:
    """Enrich a single IOC in the DB by ID."""
    conn = _get_db()
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    row = cur.execute("SELECT * FROM iocs WHERE id = ?", (ioc_id,)).fetchone()
    if not row:
        conn.close()
        return {"error": "IOC not found"}

    ioc = dict(row)
    if ioc["type"].lower() not in ("ip", "ipv4", "ipv6"):
        conn.close()
        return {"error": "Not an IP IOC"}

    result = check_ip(ioc["value"])
    if result.get("error"):
        conn.close()
        return result

    # Store enrichment in raw_data
    try:
        raw = json.loads(ioc.get("raw_data") or "{}")
    except Exception:
        raw = {}
    raw["abuseipdb"] = result
    raw["abuseipdb"]["enriched_at"] = datetime.utcnow().isoformat()

    # Boost/lower confidence based on abuse score
    abuse_score = result.get("abuse_score", 0)
    new_conf = min(100, max(0, abuse_score))

    cur.execute(
        "UPDATE iocs SET raw_data = ?, confidence = ? WHERE id = ?",
        (json.dumps(raw), new_conf, ioc_id)
    )
    conn.commit()
    conn.close()
    return result

def bulk_enrich(limit: int = 100) -> Dict:
    """Enrich all IP IOCs in DB that haven't been checked yet."""
    conn = _get_db()
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()

    rows = cur.execute("""
        SELECT id, value, type, raw_data FROM iocs
        WHERE type IN ('ip','ipv4','ipv6')
        AND is_stale = 0
        AND (raw_data NOT LIKE '%abuseipdb%' OR raw_data IS NULL)
        ORDER BY confidence DESC
        LIMIT ?
    """, (limit,)).fetchall()
    conn.close()

    stats = {"checked": 0, "enriched": 0, "errors": 0, "high_risk": 0}
    results = []

    for row in rows:
        r = enrich_ioc(row["id"])
        stats["checked"] += 1
        if not r or not isinstance(r, dict) or r.get("error"):
            stats["errors"] += 1
            if r and isinstance(r, dict) and "Rate limit" in str(r.get("error", "")):
                break
            continue
        stats["enriched"] += 1
        if r.get("abuse_score", 0) >= 75:
            stats["high_risk"] += 1
        results.append({
            "ip": row["value"],
            "abuse_score": r.get("abuse_score", 0),
            "total_reports": r.get("total_reports", 0),
            "country": r.get("country"),
            "isp": r.get("isp"),
        })

    return {"stats": stats, "results": results}

def get_enriched_iocs(min_score: int = 0, limit: int = 200) -> list:
    """Fetch IOCs that have been enriched with AbuseIPDB data."""
    conn = _get_db()
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    rows = cur.execute("""
        SELECT id, value, type, confidence, source, threat_actor,
               malware_family, raw_data, created_at
        FROM iocs
        WHERE raw_data LIKE '%abuseipdb%'
        AND type IN ('ip','ipv4','ipv6')
        ORDER BY confidence DESC
        LIMIT ?
    """, (limit,)).fetchall()
    conn.close()

    enriched = []
    for row in rows:
        ioc = dict(row)
        try:
            raw = json.loads(ioc.get("raw_data") or "{}")
            ab  = raw.get("abuseipdb", {})
        except Exception:
            ab = {}
        if ab.get("abuse_score", 0) >= min_score:
            enriched.append({
                "id":            ioc["id"],
                "ip":            ioc["value"],
                "confidence":    ioc["confidence"],
                "source":        ioc["source"],
                "threat_actor":  ioc["threat_actor"],
                "malware_family":ioc["malware_family"],
                "abuse_score":   ab.get("abuse_score", 0),
                "total_reports": ab.get("total_reports", 0),
                "last_reported": ab.get("last_reported"),
                "country":       ab.get("country"),
                "isp":           ab.get("isp"),
                "usage_type":    ab.get("usage_type"),
                "is_tor":        ab.get("is_tor", False),
                "enriched_at":   ab.get("enriched_at"),
            })
    return enriched
