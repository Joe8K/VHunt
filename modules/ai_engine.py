"""
V Hunt - AI Prediction Engine
Supports Ollama (free/local), Gemini (free), Groq (free), Anthropic (paid)
Set AI_PROVIDER in .env to choose your provider.
"""
import json
import os
from datetime import datetime
from typing import List, Dict, Optional, Any
from core.config import KEYS, get_db, MITRE_TACTICS
from modules.ai_provider import call_ai, get_provider_info

def get_client():
    info = get_provider_info()
    provider = info["provider"]
    if provider == "ollama": return True
    if provider == "gemini" and not os.getenv("GEMINI_API_KEY"): return None
    if provider == "groq" and not os.getenv("GROQ_API_KEY"): return None
    if provider == "anthropic" and not os.getenv("ANTHROPIC_API_KEY"): return None
    return True

MODEL = get_provider_info()["model"]

# ─── CONTEXT BUILDERS ─────────────────────────────────────────────────────────

def build_ioc_context(date_start=None, date_end=None, limit=200):
    """Build rich IOC context from DB for AI analysis."""
    conn = get_db()
    c = conn.cursor()

    conditions, params = [], []
    if date_start:
        conditions.append("created_at >= ?")
        params.append(date_start)
    if date_end:
        conditions.append("created_at <= ?")
        params.append(date_end)

    where = ("WHERE " + " AND ".join(conditions)) if conditions else ""
    and_ = "AND " if conditions else "WHERE "
    # Full dataset for statistics (no row limit)
    c.execute(f"SELECT type, source, malware_family, confidence, tags FROM iocs {where}", params)
    all_rows = c.fetchall()

    # Rich sample for AI context — prefer high-confidence, named malware families
    c.execute(f"""
        SELECT value, type, source, malware_family, confidence, tags, first_seen
        FROM iocs {where}
        ORDER BY
            CASE WHEN malware_family != '' AND malware_family IS NOT NULL THEN 0 ELSE 1 END,
            confidence DESC,
            created_at DESC
        LIMIT {limit}
    """, params)
    sample_rows = c.fetchall()

    # Top recent hashes with family names (most useful for prediction)
    c.execute(f"""
        SELECT value, malware_family, confidence, source
        FROM iocs {where}
        {and_}type IN ('hash','sha256_hash','md5_hash')
          AND malware_family != '' AND malware_family IS NOT NULL
        ORDER BY confidence DESC, created_at DESC
        LIMIT 30
    """, params)
    named_hashes = c.fetchall()

    # Active C2 IPs
    c.execute(f"""
        SELECT value, source, confidence, first_seen
        FROM iocs {where}
        {and_}type = 'ip'
        ORDER BY confidence DESC, created_at DESC
        LIMIT 30
    """, params)
    c2_ips = c.fetchall()

    # Phishing URLs
    c.execute(f"""
        SELECT value, source, tags
        FROM iocs {where}
        {and_}type = 'url' AND source IN ('openphish','phishtank','urlhaus')
        ORDER BY created_at DESC
        LIMIT 20
    """, params)
    phish_urls = c.fetchall()

    conn.close()

    # Aggregate statistics
    type_breakdown, families, sources, tag_counts = {}, {}, {}, {}
    for row in all_rows:
        type_breakdown[row["type"]] = type_breakdown.get(row["type"], 0) + 1
        if row["source"]:
            sources[row["source"]] = sources.get(row["source"], 0) + 1
        if row["malware_family"]:
            families[row["malware_family"]] = families.get(row["malware_family"], 0) + 1
        try:
            for tag in json.loads(row["tags"] or "[]"):
                if tag:
                    tag_counts[tag] = tag_counts.get(tag, 0) + 1
        except Exception:
            pass

    top_families = dict(sorted(families.items(), key=lambda x: x[1], reverse=True)[:20])
    top_tags     = dict(sorted(tag_counts.items(), key=lambda x: x[1], reverse=True)[:15])

    # Trend analysis: compare last 7 days vs previous 7 days
    from datetime import datetime, timedelta
    now   = datetime.utcnow()
    week1 = (now - timedelta(days=7)).isoformat()
    week2 = (now - timedelta(days=14)).isoformat()
    conn2 = get_db()
    c2_cur = conn2.cursor()
    c2_cur.execute("""
        SELECT malware_family, COUNT(*) as n FROM iocs
        WHERE malware_family != '' AND malware_family IS NOT NULL
          AND created_at >= ?
        GROUP BY malware_family
    """, (week1,))
    recent_families = {r["malware_family"]: r["n"] for r in c2_cur.fetchall()}
    c2_cur.execute("""
        SELECT malware_family, COUNT(*) as n FROM iocs
        WHERE malware_family != '' AND malware_family IS NOT NULL
          AND created_at >= ? AND created_at < ?
        GROUP BY malware_family
    """, (week2, week1))
    prev_families = {r["malware_family"]: r["n"] for r in c2_cur.fetchall()}
    conn2.close()

    trending = {}
    all_fams = set(list(recent_families.keys()) + list(prev_families.keys()))
    for fam in all_fams:
        delta = recent_families.get(fam, 0) - prev_families.get(fam, 0)
        if abs(delta) > 0:
            trending[fam] = delta

    return {
        "total_iocs":           len(all_rows),
        "type_breakdown":       type_breakdown,
        "top_malware_families": top_families,
        "top_tags":             top_tags,
        "sources":              sources,
        "named_malware_hashes": [dict(r) for r in named_hashes],
        "active_c2_ips":        [dict(r) for r in c2_ips],
        "phishing_urls":        [dict(r) for r in phish_urls],
        "sample_iocs":          [dict(r) for r in sample_rows[:30]],
        "trending_families":    trending,
    }

MALWARE_PRODUCT_MAP = {
    "clearfake":       ["browser", "chrome", "firefox", "edge", "webkit", "javascript"],
    "lockbit":         ["windows", "smb", "rdp", "active directory", "exchange", "vmware"],
    "kimsuky":         ["hwp", "hancom", "office", "word", "excel", "acrobat"],
    "lazarus":         ["cryptocurrency", "exchange", "node.js", "python", "blockchain"],
    "apt28":           ["outlook", "exchange", "winrar", "vpn", "cisco", "fortinet"],
    "cobalt strike":   ["windows", "powershell", "wmi", "rdp"],
    "vidar":           ["browser", "chrome", "firefox", "cryptocurrency", "telegram"],
    "quasar rat":      ["windows", "remote desktop", "office"],
    "mirai":           ["iot", "router", "camera", "linux", "arm"],
    "blackcat":        ["windows", "linux", "vmware", "esxi", "exchange"],
    "cl0p":            ["moveit", "fortra", "goanywhere", "file transfer"],
    "scattered spider":["okta", "mfa", "azure", "microsoft", "twilio"],
    "ransomhub":       ["windows", "esxi", "vmware", "rdp", "exchange"],
    "akira":           ["cisco", "vpn", "windows", "rdp", "active directory"],
}

def get_cves_for_malware(malware_family: str, limit: int = 5) -> list:
    """Get CVEs relevant to a malware family based on product/keyword mapping."""
    family_lower = malware_family.lower()
    keywords = []
    for k, v in MALWARE_PRODUCT_MAP.items():
        if k in family_lower or family_lower in k:
            keywords = v
            break

    conn = get_db()
    c = conn.cursor()
    if keywords:
        conditions = " OR ".join(["LOWER(description) LIKE ?" for _ in keywords])
        params = [f"%{kw}%" for kw in keywords]
        c.execute(f"""
            SELECT cve_id, description, severity, cvss_score, affected_products
            FROM vulnerabilities
            WHERE ({conditions})
            AND severity IN ('CRITICAL','HIGH')
            ORDER BY cvss_score DESC LIMIT {limit}
        """, params)
    else:
        c.execute(f"""
            SELECT cve_id, description, severity, cvss_score, affected_products
            FROM vulnerabilities
            WHERE severity IN ('CRITICAL','HIGH') AND in_wild=1
            ORDER BY cvss_score DESC LIMIT {limit}
        """)
    rows = [{"cve_id": r["cve_id"], "severity": r["severity"],
             "cvss_score": r["cvss_score"],
             "summary": (r["description"] or "")[:120]} for r in c.fetchall()]
    conn.close()
    return rows


def build_vuln_context(date_start=None, date_end=None):
    """Build rich vulnerability context including KEV, trends, and severity breakdown."""
    from datetime import datetime, timedelta
    conn = get_db()
    c = conn.cursor()

    # All vulns for stats
    conditions, params = [], []
    if date_start:
        conditions.append("published >= ?")
        params.append(date_start)
    if date_end:
        conditions.append("published <= ?")
        params.append(date_end)
    where = ("WHERE " + " AND ".join(conditions)) if conditions else ""

    c.execute(f"SELECT * FROM vulnerabilities {where} ORDER BY cvss_score DESC LIMIT 200", params)
    rows = c.fetchall()

    # CISA KEV — actively exploited, recently added
    c.execute("""
        SELECT cve_id, title, description, cvss_score, published, source
        FROM vulnerabilities
        WHERE exploit_available=1 AND in_wild=1
        ORDER BY published DESC LIMIT 20
    """)
    kev_rows = c.fetchall()

    # Critical CVEs with descriptions for AI context
    c.execute("""
        SELECT cve_id, description, severity, cvss_score, published
        FROM vulnerabilities
        WHERE severity IN ('CRITICAL','HIGH')
        ORDER BY cvss_score DESC LIMIT 15
    """)
    top_rows = c.fetchall()

    # Vendor breakdown
    c.execute("""
        SELECT title, COUNT(*) as n
        FROM vulnerabilities
        WHERE title IS NOT NULL AND title != ''
        GROUP BY title
        ORDER BY n DESC LIMIT 10
    """)

    conn.close()

    return {
        "total_vulns":  len(rows),
        "critical":     sum(1 for r in rows if (r["severity"] or "").upper() == "CRITICAL"),
        "high":         sum(1 for r in rows if (r["severity"] or "").upper() == "HIGH"),
        "in_wild":      sum(1 for r in rows if r["in_wild"]),
        "exploitable":  sum(1 for r in rows if r["exploit_available"]),
        "top_vulns":    [dict(r) for r in top_rows],
        "kev_recent":   [dict(r) for r in kev_rows[:10]],
        "avg_cvss":     round(sum(r["cvss_score"] or 0 for r in rows) / max(len(rows), 1), 1),
    }

def build_campaign_context():
    """Build campaign + threat actor context from DB"""
    conn = get_db()
    c = conn.cursor()
    c.execute("SELECT * FROM campaigns ORDER BY created_at DESC LIMIT 30")
    rows = c.fetchall()
    conn.close()
    return [dict(r) for r in rows]


def build_actor_context(news_ctx=None):
    """
    Build threat actor profiles for AI prediction context.
    Combines seeded actor profiles with news mention frequency.
    """
    conn = get_db()
    c = conn.cursor()
    c.execute("""
        SELECT name, aliases, motivation, origin, sectors, ttps, description
        FROM threat_actors
        ORDER BY name
    """)
    actors = [dict(r) for r in c.fetchall()]
    conn.close()

    if not actors:
        return {"actors": [], "most_active": []}

    # Cross-reference with news context to find most active actors
    most_active = []
    if news_ctx and news_ctx.get("trending_actors"):
        trending = news_ctx["trending_actors"]
        for actor in actors:
            name = actor["name"]
            aliases = json.loads(actor.get("aliases") or "[]")
            search_terms = [name] + aliases
            mention_count = sum(trending.get(t, 0) for t in search_terms)
            if mention_count > 0:
                most_active.append({
                    "name":        name,
                    "origin":      actor.get("origin", ""),
                    "motivation":  actor.get("motivation", ""),
                    "sectors":     json.loads(actor.get("sectors") or "[]"),
                    "ttps":        json.loads(actor.get("ttps") or "[]"),
                    "description": (actor.get("description") or "")[:200],
                    "news_mentions": mention_count,
                })
        most_active.sort(key=lambda x: x["news_mentions"], reverse=True)

    # Always include high-trending IOC actors even if not in news
    ioc_actors = ["ClearFake", "Kimsuky", "Quasar RAT", "Vidar", "Cobalt Strike Operators",
                  "Mirai Botnet Operators"]
    for actor in actors:
        if actor["name"] in ioc_actors:
            if not any(a["name"] == actor["name"] for a in most_active):
                most_active.append({
                    "name":        actor["name"],
                    "origin":      actor.get("origin", ""),
                    "motivation":  actor.get("motivation", ""),
                    "sectors":     json.loads(actor.get("sectors") or "[]"),
                    "ttps":        json.loads(actor.get("ttps") or "[]"),
                    "description": (actor.get("description") or "")[:200],
                    "news_mentions": 0,
                })

    return {
        "actors":      actors,
        "most_active": most_active[:8],
        "total":       len(actors),
    }


def build_news_context(days=7, limit=50):
    """
    Extract threat intelligence signals from recent news articles.
    Returns trending actors, malware mentions, and campaign headlines.
    """
    from datetime import datetime, timedelta
    import re as _re
    conn = get_db()
    c = conn.cursor()
    cutoff = (datetime.utcnow() - timedelta(days=days)).isoformat()
    c.execute("""
        SELECT title, summary, source, fetched_at
        FROM news_feed
        WHERE fetched_at >= ?
        ORDER BY fetched_at DESC
        LIMIT ?
    """, (cutoff, limit))
    rows = c.fetchall()
    conn.close()

    # Known threat actor patterns to scan for
    actor_patterns = [
        "APT28","APT29","APT40","APT41","APT43","Lazarus","Kimsuky","Sandworm",
        "Volt Typhoon","Salt Typhoon","Scattered Spider","BlackCat","ALPHV",
        "LockBit","Cl0p","REvil","Conti","BlackBasta","Play","Akira","Rhysida",
        "FIN7","FIN8","TA453","TA505","UNC3944","Midnight Blizzard","Fancy Bear",
        "Cozy Bear","Charming Kitten","Earth Preta","Mustang Panda","DragonForce",
        "RansomHub","Qilin","Medusa","INC Ransom","North Korea","China","Russia","Iran"
    ]

    # Malware/tool patterns
    malware_patterns = [
        "ransomware","stealer","RAT","trojan","backdoor","rootkit","botnet",
        "loader","dropper","keylogger","wiper","infostealer","cryptominer",
        "cobalt strike","sliver","brute ratel","metasploit","mimikatz"
    ]

    actor_mentions = {}
    malware_mentions = {}
    headlines = []
    sector_mentions = {}
    geo_mentions = {}

    sectors = ["healthcare","finance","government","energy","education",
               "manufacturing","retail","telecom","defense","critical infrastructure"]
    geos = ["united states","europe","asia","china","russia","middle east",
            "ukraine","india","uk","germany","nato","australia","japan","korea"]

    for row in rows:
        text = ((row["title"] or "") + " " + (row["summary"] or "")).lower()
        full_title = row["title"] or ""

        # Count actor mentions
        for actor in actor_patterns:
            if actor.lower() in text:
                actor_mentions[actor] = actor_mentions.get(actor, 0) + 1

        # Count malware/technique mentions
        for mal in malware_patterns:
            if mal.lower() in text:
                malware_mentions[mal] = malware_mentions.get(mal, 0) + 1

        # Sector targeting signals
        for sector in sectors:
            if sector in text:
                sector_mentions[sector] = sector_mentions.get(sector, 0) + 1

        # Geographic signals
        for geo in geos:
            if geo in text:
                geo_mentions[geo] = geo_mentions.get(geo, 0) + 1

        # Collect high-signal headlines (contain actor or CVE mention)
        if any(a.lower() in text for a in actor_patterns[:20]) or "cve-" in text.lower():
            headlines.append(f"[{row['source']}] {full_title[:100]}")

    # Sort by frequency
    top_actors   = dict(sorted(actor_mentions.items(),  key=lambda x: x[1], reverse=True)[:15])
    top_malware  = dict(sorted(malware_mentions.items(), key=lambda x: x[1], reverse=True)[:10])
    top_sectors  = dict(sorted(sector_mentions.items(), key=lambda x: x[1], reverse=True)[:8])
    top_geos     = dict(sorted(geo_mentions.items(),    key=lambda x: x[1], reverse=True)[:8])

    return {
        "trending_actors":    top_actors,
        "trending_malware":   top_malware,
        "target_sectors":     top_sectors,
        "target_regions":     top_geos,
        "key_headlines":      headlines[:15],
        "article_count":      len(rows),
        "days_analyzed":      days,
    }


def build_mitre_context():
    """
    Count MITRE ATT&CK technique frequency from IOC tags and ThreatFox data.
    Returns which techniques are most active in current threat landscape.
    """
    import re as _re
    conn = get_db()
    c = conn.cursor()

    # Extract technique IDs from tags and raw_data
    c.execute("""
        SELECT tags, raw_data, malware_family, source
        FROM iocs
        WHERE source IN ('threatfox', 'otx', 'malwarebazaar')
          AND (tags IS NOT NULL OR raw_data IS NOT NULL)
        ORDER BY created_at DESC
        LIMIT 2000
    """)
    rows = c.fetchall()
    conn.close()
    # Pull technique→tactic mapping from stored ATT&CK DB
    db_techniques = {}
    try:
        conn2 = get_db()
        c2 = conn2.cursor()
        c2.execute('SELECT COUNT(*) FROM mitre_techniques')
        if c2.fetchone()[0] > 0:
            c2.execute('''
                SELECT technique_id, name, tactic, platforms
                FROM mitre_techniques WHERE is_subtechnique=0
                ORDER BY technique_id ASC LIMIT 200
            ''')
            for row in c2.fetchall():
                try:
                    tactics = json.loads(row['tactic'] or '[]')
                    for tac in tactics:
                        db_techniques.setdefault(tac, []).append({
                            'id': row['technique_id'], 'name': row['name'],
                            'platforms': json.loads(row['platforms'] or '[]'),
                        })
                except Exception:
                    pass
        conn2.close()
    except Exception:
        pass


    technique_counts = {}
    tactic_counts    = {}

    # MITRE technique pattern
    t_pattern = _re.compile(r'T\d{4}(?:\.\d{3})?')

    # Tactic keywords
    tactic_keywords = {
        "initial-access":       ["phishing","exploit","external","supply chain","drive-by"],
        "execution":            ["powershell","cmd","script","macro","wmi","dll"],
        "persistence":          ["registry","scheduled","startup","service","bootkit"],
        "privilege-escalation": ["uac bypass","token","exploit","sudo","setuid"],
        "defense-evasion":      ["obfuscat","encode","pack","rootkit","timestomp"],
        "credential-access":    ["credential","password","hash","kerberos","lsass"],
        "discovery":            ["scan","enum","recon","network","system info"],
        "lateral-movement":     ["smb","rdp","wmi","pass the hash","lateral"],
        "collection":           ["keylog","screenshot","clipboard","browser","email"],
        "command-and-control":  ["c2","c&c","beacon","dns tunnel","http","https"],
        "exfiltration":         ["exfil","upload","ftp","dns","cloud"],
        "impact":               ["ransom","encrypt","wipe","ddos","destruct"],
    }

    for row in rows:
        text = ((row["tags"] or "") + " " + (row["raw_data"] or "")[:500]).lower()

        # Count explicit technique IDs
        for match in t_pattern.findall(text):
            technique_counts[match] = technique_counts.get(match, 0) + 1

        # Count tactic signals
        for tactic, keywords in tactic_keywords.items():
            for kw in keywords:
                if kw in text:
                    tactic_counts[tactic] = tactic_counts.get(tactic, 0) + 1
                    break

    top_techniques = dict(sorted(technique_counts.items(), key=lambda x: x[1], reverse=True)[:20])
    top_tactics    = dict(sorted(tactic_counts.items(),    key=lambda x: x[1], reverse=True))

    return {
        "top_techniques": top_techniques,
        "top_tactics":    top_tactics,
        "total_analyzed":  len(rows),
        "tactic_breakdown": {k: v[:5] for k, v in db_techniques.items()},
        "total_in_db":     sum(len(v) for v in db_techniques.values()),
    }


def build_geo_context():
    """
    Extract geographic targeting signals from IOC country codes and news.
    """
    conn = get_db()
    c = conn.cursor()

    # Country data from Feodo C2 IPs
    c.execute("""
        SELECT raw_data FROM iocs
        WHERE source = 'feodo_tracker'
        LIMIT 500
    """)
    rows = c.fetchall()
    conn.close()

    country_counts = {}
    for row in rows:
        try:
            import json as _json
            data = _json.loads(row["raw_data"] or "{}")
            country = data.get("country", "")
            if country:
                country_counts[country] = country_counts.get(country, 0) + 1
        except Exception:
            pass

    return {
        "c2_countries": dict(sorted(country_counts.items(), key=lambda x: x[1], reverse=True)[:15])
    }


# ─── AI PREDICTION FUNCTIONS ──────────────────────────────────────────────────

def predict_novel_attack_pattern(
    date_start: Optional[str] = None,
    date_end: Optional[str] = None,
    focus_sector: Optional[str] = None,
    focus_region: Optional[str] = None,
    base_technique: Optional[str] = None,
    num_patterns: int = 3,
) -> Dict:
    """
    Core AI function: Generate never-seen attack patterns based on
    historical data from specified date range.
    """
    # AI provider auto-detected from AI_PROVIDER env var
    
    ioc_ctx    = build_ioc_context(date_start, date_end)
    vuln_ctx   = build_vuln_context(date_start, date_end)
    campaigns  = build_campaign_context()
    news_ctx   = build_news_context(days=7)
    mitre_ctx  = build_mitre_context()
    geo_ctx    = build_geo_context()
    actor_ctx  = build_actor_context(news_ctx)
    
    # Format rich IOC data for AI context
    malware_lines = "\n".join(
        f"  - {r['malware_family']} (confidence:{r['confidence']}, source:{r['source']})"
        for r in ioc_ctx.get("named_malware_hashes", [])[:20]
    ) or "  (no named malware families in current dataset)"

    c2_lines = "\n".join(
        f"  - {r['value']} [{r['source']}, confidence:{r['confidence']}]"
        for r in ioc_ctx.get("active_c2_ips", [])[:15]
    ) or "  (none)"

    phish_lines = "\n".join(
        f"  - {r['value'][:80]} [{r['source']}]"
        for r in ioc_ctx.get("phishing_urls", [])[:8]
    ) or "  (none)"

    # Format vulnerability data — mapped to top malware families for accuracy
    top_families = list(ioc_ctx.get('top_malware_families', {}).keys())[:5]
    mapped_cves = []
    seen_cves = set()
    for fam in top_families:
        for cve in get_cves_for_malware(fam, limit=3):
            if cve['cve_id'] not in seen_cves:
                cve['malware_family'] = fam
                mapped_cves.append(cve)
                seen_cves.add(cve['cve_id'])
    # Fall back to top CVEs if no mapped ones found
    if not mapped_cves:
        mapped_cves = vuln_ctx.get('top_vulns', [])[:10]
    cve_lines = "\n".join(
        f"  - {v['cve_id']} CVSS:{v.get('cvss_score','?')} {v.get('severity','')} "
        f"[relevant to: {v.get('malware_family','')}] — {v.get('summary', v.get('description',''))[:100]}"
        for v in mapped_cves[:12]
    ) or "  (none)"

    kev_lines = "\n".join(
        f"  - {v['cve_id']} ({v.get('vendor','')} {v.get('product','')}) due:{v.get('due_date','')}"
        for v in vuln_ctx.get("kev_recent", [])[:8]
    ) or "  (none)"

    # Trend analysis — rising vs declining threats
    trending = ioc_ctx.get("trending_families", {})
    trend_lines = "\n".join(
        f"  - {fam}: {delta:+d} IOCs (RISING)" if delta > 0 else f"  - {fam}: {delta:+d} IOCs"
        for fam, delta in sorted(trending.items(), key=lambda x: x[1], reverse=True)[:10]
    ) or "  (no trend data)"

    context_str = f"""=== V HUNT THREAT INTELLIGENCE — {date_start or 'ALL-TIME'} to {date_end or 'PRESENT'} ===

[IOC STATISTICS]
Total IOCs in database: {ioc_ctx['total_iocs']}
Type breakdown: {json.dumps(ioc_ctx['type_breakdown'])}
Top threat tags: {json.dumps(ioc_ctx.get('top_tags', {}))}

[ACTIVE MALWARE FAMILIES — ranked by frequency in your data]
Top families: {json.dumps(ioc_ctx['top_malware_families'])}

Named malware samples (use these specific families in predictions):
{malware_lines}

[ACTIVE C2 INFRASTRUCTURE — real IPs from your collected intelligence]
{c2_lines}

[ACTIVE PHISHING CAMPAIGNS]
{phish_lines}

[TRENDING THREATS — rising activity in recent data]
{trend_lines}

[VULNERABILITY INTELLIGENCE]
Total CVEs: {vuln_ctx['total_vulns']} | Critical: {vuln_ctx['critical']} | High: {vuln_ctx['high']}
Actively exploited in wild: {vuln_ctx['in_wild']}

Top CVEs by severity (USE ONLY THESE CVE IDs — never invent CVE IDs):
{cve_lines}

CISA KEV — recently added exploited vulnerabilities (highest priority):
{kev_lines}

[ACTIVE CAMPAIGNS]
{json.dumps([c['name'] for c in campaigns[:10]])}

[THREAT ACTOR ACTIVITY — from {news_ctx['article_count']} news articles (last {news_ctx['days_analyzed']} days)]
Trending actors (mention count): {json.dumps(news_ctx['trending_actors'])}
Trending attack types: {json.dumps(news_ctx['trending_malware'])}

[KNOWN THREAT ACTOR PROFILES — most active based on IOC data + news]
{chr(10).join(
    f"  • {a['name']} ({a['origin']}) — {a['motivation']} — targets: {', '.join(a['sectors'][:3])} — TTPs: {', '.join(a['ttps'][:4])} — {a['description'][:120]}"
    for a in actor_ctx['most_active'][:6]
)}

[KEY THREAT HEADLINES — use these as prediction signals]
{chr(10).join(news_ctx['key_headlines'][:12])}

[GEOGRAPHIC TARGETING SIGNALS]
Most targeted regions (from news): {json.dumps(news_ctx['target_regions'])}
Most targeted sectors (from news): {json.dumps(news_ctx['target_sectors'])}
Active C2 countries: {json.dumps(geo_ctx['c2_countries'])}

[MITRE ATT&CK TECHNIQUE FREQUENCY — most active techniques in your data]
Top techniques observed: {json.dumps(mitre_ctx['top_techniques'])}
Most active tactics: {json.dumps(mitre_ctx['top_tactics'])}
ATT&CK DB available ({mitre_ctx['total_in_db']} techniques across {len(mitre_ctx['tactic_breakdown'])} tactics):
{chr(10).join(
    f"  {tac.upper()}: " + ", ".join(f"{t['id']} {t['name']}" for t in techs[:4])
    for tac, techs in list(mitre_ctx['tactic_breakdown'].items())[:8]
)}"""
    
    focus_prompt = ""
    if focus_sector:
        focus_prompt += f"\nFocus on attacks targeting the {focus_sector} sector."
    if focus_region:
        focus_prompt += f"\nFocus on attacks targeting {focus_region} region."
    if base_technique:
        focus_prompt += f"\nEvolve or combine techniques related to: {base_technique}"
    
    prompt = f"""You are V Hunt, an elite Cyber Threat Intelligence prediction engine. Analyze the real threat data below and generate {num_patterns} novel attack pattern predictions.
{focus_prompt}
THREAT INTELLIGENCE DATA:
{context_str}

TASK: Generate exactly {num_patterns} novel attack patterns grounded in the data above.
Think step by step through this exact reasoning process:

STEP 1 — THREAT ACTOR PROFILING: Use the KNOWN THREAT ACTOR PROFILES section above.
For each prediction, pick one actor from the "most active" list. Use their:
- Origin country to set the attacker's likely infrastructure location
- Target sectors as your prediction's target sectors
- TTPs list as the foundation of your attack chain
- Description to understand their past behavior and likely next evolution
Cross-reference with TRENDING IOC FAMILIES — if the actor's known malware appears
in trending data, that confirms they are currently active.
Name the specific actor in your prediction title (e.g. "Kimsuky-style APT campaign").

STEP 2 — VULNERABILITY SELECTION: From the CVE list above, find CVEs that match the
malware's typical targets (web apps, email clients, VPN appliances, etc).
ONLY use CVE IDs that appear VERBATIM in the data above. Never create new CVE IDs.

STEP 3 — C2 INFRASTRUCTURE: Look at the active C2 IPs and their confidence scores.
Infer what protocol/port patterns the active campaigns are using.

STEP 4 — NOVEL COMBINATION: Combine trending actor + malware + CVE + geographic target.
Use the KEY HEADLINES above as signals — if headlines mention a specific target sector
(e.g. healthcare, NATO, energy), your prediction should target that sector.
The novelty comes from the specific COMBINATION of real observed elements, not invention.
Reference specific countries from C2 COUNTRIES as likely attacker origin.

STEP 5 — ATTACK CHAIN: Build a realistic 5-7 phase kill chain using real MITRE ATT&CK
technique IDs. PRIORITIZE techniques from the TOP TECHNIQUES OBSERVED list above —
these are the actual techniques active in your threat data right now.
Each prediction must use DIFFERENT techniques — no two predictions should share the same chain.
For initial access: rotate between T1190, T1203, T1566, T1195, T1078, T1133, T1189.
For execution: rotate between T1059.001, T1059.003, T1059.005, T1047, T1204, T1203.
For C2: rotate between T1071.001, T1071.004, T1095, T1090, T1102, T1573.

CRITICAL OUTPUT RULES:
- Return ONLY a valid JSON array. No preamble, no explanation, no markdown.
- Start your response with [ and end with ]
- Each element must be a complete JSON object matching the schema below exactly
- Use only real MITRE ATT&CK technique IDs (T1xxx format)
- Base predictions on the ACTUAL malware families and CVEs in the data above
- CRITICAL: Only use CVE IDs copied EXACTLY from the "Top CVEs" or "CISA KEV" lists above. If you cannot find a suitable CVE in those lists, describe the vulnerability class without a CVE ID. Never generate a CVE ID that is not in the list above.

JSON SCHEMA for each prediction:
{{
  "pattern_id": "VP-<6-char-hex>",
  "title": "Specific title referencing real malware or CVE from the data",
  "threat_level": "CRITICAL|HIGH|MEDIUM",
  "confidence": <integer 40-95>,
  "summary": "2-3 sentences explaining what is novel about this pattern",
  "attack_flow": [
    {{"phase": "initial-access", "technique_id": "T1190", "technique": "Exploit Public-Facing Application", "description": "Specific action using named CVE"}},
    {{"phase": "execution", "technique_id": "T1059.001", "technique": "PowerShell", "description": "Payload detail"}},
    {{"phase": "persistence", "technique_id": "T1053.005", "technique": "Scheduled Task", "description": "Persistence mechanism"}},
    {{"phase": "command-and-control", "technique_id": "T1071.001", "technique": "Web Protocols", "description": "C2 mechanism"}},
    {{"phase": "impact", "technique_id": "T1486", "technique": "Data Encrypted for Impact", "description": "Final objective"}}
  ],
  "target_sectors": ["Finance", "Healthcare"],
  "target_regions": ["North America", "Europe"],
  "malware_evolution": "How a specific named malware family from the data evolves here",
  "novel_aspects": ["novel element 1", "novel element 2", "novel element 3"],
  "indicators_to_watch": {{
    "behavioral": ["detection indicator 1", "detection indicator 2"],
    "network": ["network pattern to watch"],
    "file": ["file artifact pattern"]
  }},
  "mitre_techniques": ["T1190", "T1059.001", "T1053.005", "T1071.001", "T1486"],
  "defensive_recommendations": [
    "Specific SIEM rule or detection logic",
    "Specific hardening action",
    "Specific hunting query"
  ],
  "reasoning": "Which specific malware families, CVEs, and IOCs from the data led to this prediction",
  "based_on": ["malware family from data", "CVE-from-data", "source-name"]
}}

Return ONLY the JSON array. Begin with [ and end with ]"""
    
    try:
        raw = call_ai(prompt, max_tokens=6000, task="predict")
        # Strip any markdown fences
        if raw.startswith("```"):
            raw = raw.split("```")[1]
            if raw.startswith("json"):
                raw = raw[4:]
        patterns = json.loads(raw)
        
        # Store predictions in DB
        _store_predictions(patterns, date_start, date_end)
        
        return {
            "success": True,
            "predictions": patterns,
            "generated_at": datetime.utcnow().isoformat(),
            "based_on_iocs": ioc_ctx['total_iocs'],
            "based_on_vulns": vuln_ctx['total_vulns'],
            "date_range": f"{date_start} to {date_end}",
        }
    except json.JSONDecodeError as e:
        return {"error": f"JSON parse error: {e}", "raw": raw[:500]}
    except Exception as e:
        return {"error": str(e)}

def _store_predictions(patterns, date_start, date_end):
    conn = get_db()
    c = conn.cursor()
    for p in patterns:
        if not isinstance(p, dict):
            continue
        c.execute("""
            INSERT INTO predictions
            (title, prediction_type, confidence, target_sectors, target_regions,
             predicted_ttps, reasoning, based_on_sources, date_range_start, date_range_end,
             generated_at, ai_model)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            p.get("title", ""),
            p.get("threat_level", "MEDIUM"),
            p.get("confidence", 50),
            json.dumps(p.get("target_sectors", [])),
            json.dumps(p.get("target_regions", [])),
            json.dumps(p.get("mitre_techniques", [])),
            p.get("reasoning", ""),
            json.dumps(p.get("based_on", [])),
            date_start or "",
            date_end or "",
            datetime.utcnow().isoformat(),
            MODEL,
        ))
    conn.commit()
    conn.close()

def _extract_json(raw: str) -> dict:
    import re as _re, json as _json
    t = raw.strip()
    # Strategy 1: find first { and last } — most reliable for blog posts
    # where content field contains markdown with backticks
    first_brace = t.find('{')
    last_brace  = t.rfind('}')
    if first_brace != -1 and last_brace != -1 and last_brace > first_brace:
        candidate = t[first_brace:last_brace+1]
        try:
            return _json.loads(candidate)
        except Exception:
            pass
    # Strategy 2: strip markdown fences then parse
    import re as _re2
    t = _re2.sub(r"^[ \t]*```(?:json)?[ \t]*\n?", "", t)
    t = _re2.sub(r"\n?[ \t]*```[ \t]*$", "", t)
    t = t.strip()
    # Re-try brace extraction after fence strip
    first_brace = t.find('{')
    last_brace  = t.rfind('}')
    if first_brace != -1 and last_brace != -1 and last_brace > first_brace:
        candidate = t[first_brace:last_brace+1]
        try:
            return _json.loads(candidate)
        except Exception:
            pass
    # Direct parse
    try:
        return _json.loads(t)
    except Exception:
        pass
    # Extract first { ... } block
    m = _re.search(r"\{.*\}", t, _re.DOTALL)
    if m:
        candidate = m.group(0)
        try:
            return _json.loads(candidate)
        except Exception:
            pass
        # Remove ASCII control chars except normal whitespace
        cleaned = "".join(c if ord(c) >= 32 or c in "\n\r\t" else " " for c in candidate)
        try:
            return _json.loads(cleaned)
        except Exception:
            pass
    # Last resort: response was truncated — find last complete field and close the JSON
    import re as _re3
    # Find the opening brace
    brace = raw.find("{")
    if brace != -1:
        partial = raw[brace:]
        # Try closing it at last complete key-value pair (last comma or last complete value)
        # Walk back from end to find a clean truncation point
        for i in range(len(partial) - 1, max(len(partial) - 2000, 0), -1):
            attempt = partial[:i].rstrip().rstrip(",") + "}"

            try:
                result = _json.loads(attempt)
                result["_truncated"] = True
                return result
            except Exception:
                continue
    # Last resort: truncated response — recover by closing at last valid point
    brace = raw.find("{")
    if brace != -1:
        partial = raw[brace:]
        for i in range(len(partial) - 1, max(len(partial) - 2000, 0), -1):
            attempt = partial[:i].rstrip().rstrip(",") + "\n}"
            try:
                import json as _j2
                result = _j2.loads(attempt)
                result["_truncated"] = True
                return result
            except Exception:
                continue
    # Last resort: truncated response - recover by closing at last valid point
    brace = raw.find('{')
    if brace != -1:
        partial = raw[brace:]
        for i in range(len(partial) - 1, max(len(partial) - 2000, 0), -1):
            attempt = partial[:i].rstrip().rstrip(',') + '}'
            try:
                import json as _j2
                result = _j2.loads(attempt)
                result['_truncated'] = True
                return result
            except Exception:
                continue
    raise ValueError("Could not extract JSON. Raw start: " + raw[:300])



def analyze_ioc(ioc_value: str, ioc_type: str, enrichment_data: Dict = None) -> Dict:
    """AI-powered IOC analysis"""
    # AI provider auto-detected from AI_PROVIDER env var
    
    enrichment_str = json.dumps(enrichment_data, indent=2) if enrichment_data else "No enrichment available"
    
    prompt = f"""You are a senior CTI analyst at V Hunt. Analyze this indicator of compromise:

IOC Value: {ioc_value}
IOC Type: {ioc_type}
Enrichment Data: {enrichment_str}

Provide a comprehensive analysis in JSON format:
{{
  "verdict": "MALICIOUS|SUSPICIOUS|CLEAN|UNKNOWN",
  "confidence": <0-100>,
  "threat_category": "RAT|Stealer|Ransomware|APT|Botnet|Phishing|Exploit|etc",
  "associated_actors": [],
  "associated_campaigns": [],
  "mitre_techniques": [],
  "risk_score": <0-10>,
  "summary": "2-3 sentence analysis",
  "recommendations": ["action1", "action2"],
  "context": "detailed context about this IOC"
}}

Return ONLY valid JSON."""
    
    try:
        raw = call_ai(prompt, max_tokens=1000, task="ioc_lookup")
        return _extract_json(raw)
    except Exception as e:
        return {"error": str(e)}

def generate_threat_report(report_type: str, data: Dict, custom_instructions: str = "") -> Dict:
    """Generate professional threat reports"""
    # AI provider auto-detected from AI_PROVIDER env var
    
    report_templates = {
        "malware_analysis": "detailed malware analysis report for a SOC team",
        "threat_actor":     "threat actor profile for an IR team",
        "campaign":         "campaign intelligence report for security leadership",
        "vulnerability":    "vulnerability impact assessment for a CISO",
        "weekly_summary":   "weekly threat intelligence summary for security analysts",
        "executive":        "executive-level threat briefing (non-technical, risk-focused)",
        "prediction":       "predictive threat intelligence report with forward-looking analysis",
    }
    
    template = report_templates.get(report_type, "threat intelligence report")
    
    # Slim context to keep prompt under token limit
    _ioc = data.get("ioc_summary", {}) or {}
    _vuln = data.get("vuln_summary", {}) or {}
    def _top(d, n):
        if isinstance(d, dict): return dict(list(d.items())[:n])
        if isinstance(d, list): return d[:n]
        return {}
    slim = {
        "total_iocs": _ioc.get("total_iocs", 0),
        "type_breakdown": _top(_ioc.get("type_breakdown", {}), 6),
        "top_malware": _top(_ioc.get("top_malware_families", {}), 5),
        "top_sources": _top(_ioc.get("sources", {}), 4),
        "trending": _top(_ioc.get("trending_families", {}), 5),
        "total_vulns": _vuln.get("total_vulns", 0),
        "critical_vulns": _vuln.get("critical", 0),
        "in_wild": _vuln.get("in_wild", 0),
        "avg_cvss": _vuln.get("avg_cvss", 0),
        "top_vulns": [{k: (v[:120] if k == "description" else v) for k, v in c.items()} for c in (_vuln.get("top_vulns") or [])[:3]],
        "focus": data.get("report_focus", report_type),
    }
    slim_str = json.dumps(slim, indent=2)

    prompt = f"""You are V Hunt's automated threat reporting system. Generate a professional {template}.

Input Data:
{slim_str}

{custom_instructions}

Generate a comprehensive, professional report with the following sections as appropriate:
- Executive Summary
- Key Findings (top threats, malware families, CVEs)
- Defensive Recommendations

Format as a JSON object:
{{
  "title": "Report title",
  "classification": "TLP:WHITE|TLP:GREEN|TLP:AMBER",
  "severity": "CRITICAL|HIGH|MEDIUM|LOW",
  "summary": "2-3 sentence executive summary",
  "sections": [
    {{"heading": "Section Name", "content": "Full section content in markdown"}},
    ...
  ],
  "iocs": {{"ips": [], "domains": [], "hashes": [], "urls": []}},
  "mitre_techniques": [],
  "recommendations": [],
  "tags": []
}}
Return ONLY valid JSON."""
    try:
        raw = call_ai(prompt, max_tokens=6000, task="report")
        report = _extract_json(raw)

        # Store in DB
        conn = get_db()
        c = conn.cursor()
        c.execute("""
            INSERT INTO reports (title, report_type, content, summary, tags, severity)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            report.get("title", ""),
            report_type,
            json.dumps(report),
            report.get("summary", ""),
            json.dumps(report.get("tags", [])),
            report.get("severity", "MEDIUM"),
        ))
        report["report_id"] = c.lastrowid
        conn.commit()
        conn.close()
        
        return report
    except Exception as e:
        return {"error": str(e)}

def generate_blog_post(topic: str, source_data: Dict = None, style: str = "technical") -> Dict:
    """Generate blog-style threat writeup"""
    # AI provider auto-detected from AI_PROVIDER env var
    
    styles = {
        "technical":   "technical deep-dive for security professionals",
        "analyst":     "analyst-friendly narrative explaining attack patterns",
        "executive":   "executive-level briefing on business risk",
        "educational": "educational post explaining a threat concept clearly",
    }
    
    style_desc = styles.get(style, "technical deep-dive")
    data_str = json.dumps(source_data, indent=2)[:2000] if source_data else ""
    
    prompt = f"""You are V Hunt's threat intelligence blogger. Write a compelling {style_desc} blog post.

Topic: {topic}
Source Intelligence: {data_str}

Generate a high-quality blog post that:
1. Has a compelling, specific title
2. Opens with a hook about why this matters NOW
3. Explains technical details clearly
4. Maps to real-world impact
5. Includes defensive guidance
6. Uses threat intelligence terminology correctly

Return as JSON:
{{
  "title": "Compelling blog title",
  "slug": "url-friendly-slug",
  "category": "Malware|APT|Vulnerability|Ransomware|Phishing|Prediction|etc",
  "tags": ["tag1", "tag2", "tag3"],
  "summary": "2-sentence summary for preview",
  "content": "Full blog post content in markdown format (800-1200 words)",
  "key_takeaways": ["takeaway1", "takeaway2", "takeaway3"],
  "tlp": "TLP:WHITE",
  "severity": "HIGH|MEDIUM|LOW"
}}

Return ONLY valid JSON."""
    
    try:
        raw = call_ai(prompt, max_tokens=6000, task="blog")
        post = _extract_json(raw)
        
        # Store in DB
        conn = get_db()
        c = conn.cursor()
        c.execute("""
            INSERT INTO blog_posts (title, slug, content, summary, tags, category, source_data, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, datetime('now'))
        """, (
            post.get("title", ""),
            post.get("slug", ""),
            post.get("content", ""),
            post.get("summary", ""),
            json.dumps(post.get("tags", [])),
            post.get("category", ""),
            data_str,
        ))
        post["post_id"] = c.lastrowid
        conn.commit()
        conn.close()
        
        return post
    except Exception as e:
        return {"error": str(e)}

def correlate_and_analyze(date_start=None, date_end=None) -> Dict:
    """AI-powered correlation of all collected intelligence"""
    # AI provider auto-detected from AI_PROVIDER env var
    
    ioc_ctx = build_ioc_context(date_start, date_end, limit=500)
    vuln_ctx = build_vuln_context(date_start, date_end)
    
    prompt = f"""You are V Hunt's senior threat analyst. Perform a comprehensive correlation analysis.

INTELLIGENCE DATA:
IOCs: {json.dumps(ioc_ctx, indent=2)[:2000]}
Vulnerabilities: {json.dumps(vuln_ctx, indent=2)[:1000]}

Identify:
1. Emerging threat campaigns
2. Malware family relationships
3. Likely threat actors
4. Targeted sectors and regions
5. Attack pattern evolution
6. Critical vulnerabilities being actively exploited

Return as JSON:
{{
  "emerging_campaigns": [{{"name": "", "confidence": 0, "description": "", "ioc_count": 0, "mitre_ttps": []}}],
  "active_threat_actors": [{{"name": "", "confidence": 0, "motivation": "", "active_since": ""}}],
  "critical_vulnerabilities": [{{"cve_id": "", "cvss": 0, "actively_exploited": false, "recommendation": ""}}],
  "malware_clusters": [{{"family": "", "variants": [], "trend": "increasing|stable|declining"}}],
  "sector_risk": {{"Finance": 0-100, "Healthcare": 0-100, "Government": 0-100, "Energy": 0-100, "Technology": 0-100}},
  "overall_threat_level": "CRITICAL|HIGH|MEDIUM|LOW",
  "key_insights": ["insight1", "insight2", "insight3"],
  "recommended_actions": ["action1", "action2", "action3"]
}}

Return ONLY valid JSON."""
    
    try:
        raw = call_ai(prompt, max_tokens=2000, task="correlate")
        if raw.startswith("```"):
            raw = raw.split("```")[1]
            if raw.startswith("json"):
                raw = raw[4:]
        return json.loads(raw)
    except Exception as e:
        return {"error": str(e)}

def chat_with_intel(message: str, conversation_history: List = None) -> str:
    """Interactive AI chat about threat intelligence"""
    # AI provider auto-detected from AI_PROVIDER env var
    
    ioc_ctx = build_ioc_context(limit=100)
    vuln_ctx = build_vuln_context()
    
    system = f"""You are V Hunt, an advanced Cyber Threat Intelligence AI assistant.
You have access to real threat intelligence collected from dozens of sources.

Current Intelligence Summary:
- IOCs in database: {ioc_ctx['total_iocs']}
- Top malware families: {list(ioc_ctx['top_malware_families'].keys())[:10]}
- CVEs tracked: {vuln_ctx['total_vulns']} (Critical: {vuln_ctx['critical']})
- Active exploitation: {vuln_ctx['in_wild']} CVEs exploited in the wild

Answer questions about threats, analyze IOCs, explain attack patterns, map to MITRE ATT&CK,
and provide actionable intelligence. Be specific, accurate, and analyst-grade in your responses."""
    
    messages = list(conversation_history or [])
    messages.append({"role": "user", "content": message})
    
    try:
        # Build prompt from conversation history
        history_text = ""
        for msg in messages[:-1]:
            role = "User" if msg["role"]=="user" else "Assistant"
            msg_content = msg["content"]
            history_text += f"{role}: {msg_content}\n\n"


        last_content = messages[-1]["content"]
        full_prompt = history_text + f"User: {last_content}" if messages else message
        return call_ai(full_prompt, system=system, max_tokens=1500)
    except Exception as e:
        return f"Error: {e}"
