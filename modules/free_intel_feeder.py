"""
V Hunt — Free Intel Auto-Feeder
Automatically feeds ZoomEye, FOFA, Pulsedive, IntelX, CRT.sh data into VHunt.
- Every 5 min: scan tracked keywords across providers
- Auto-import results into IOC table
- Pulsedive auto-enriches every new IOC
- CRT.sh runs on every domain IOC
- IntelX feeds into dark web alerts
"""
import threading
import time
import sqlite3
import os
import json
import re
from datetime import datetime, timezone

DB = "/opt/vhunt/data/vhunt.db"

_status = {
    "zoomeye":   {"last_run": None, "last_count": 0, "status": "idle"},
    "fofa":      {"last_run": None, "last_count": 0, "status": "idle"},
    "pulsedive": {"last_run": None, "last_count": 0, "status": "idle"},
    "intelx":    {"last_run": None, "last_count": 0, "status": "idle"},
    "crtsh":     {"last_run": None, "last_count": 0, "status": "idle"},
    "started_at": datetime.now(timezone.utc).isoformat(),
}

INTERVALS = {
    "pulsedive": 300,    # 5 min — enrich new IOCs
    "crtsh":     300,    # 5 min — subdomain enum on domain IOCs
    "zoomeye":   1800,   # 30 min — asset search
    "fofa":      1800,   # 30 min — asset search
    "intelx":    3600,   # 1 hour — darkweb/breach search
}

def get_db():
    conn = sqlite3.connect(DB, timeout=30)
    conn.row_factory = sqlite3.Row
    return conn

def _now():
    return datetime.now(timezone.utc).isoformat()

def _insert_ioc(conn, value, ioc_type, source, confidence=75, tags='', threat_actor='', malware_family=''):
    """Insert IOC into main iocs table"""
    try:
        c = conn.cursor()
        c.execute("""INSERT OR IGNORE INTO iocs
            (value, type, source, confidence, first_seen, last_seen, tags, threat_actor, malware_family, created_at)
            VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (value, ioc_type, source, confidence, _now(), _now(), tags, threat_actor, malware_family, _now()))
        return c.rowcount
    except:
        return 0

def _get_tracked_keywords(conn):
    """Get keywords from social_keywords table"""
    try:
        rows = conn.execute("SELECT keyword FROM social_keywords WHERE keyword != '' LIMIT 20").fetchall()
        return [r['keyword'] for r in rows]
    except:
        return ['CVE-', 'ransomware', 'APT', 'exploit', 'malware', 'C2', 'phishing']

def _get_domain_iocs(conn, limit=20):
    """Get domain IOCs that haven't been CRT.sh enriched"""
    try:
        rows = conn.execute("""
            SELECT value FROM iocs
            WHERE type IN ('domain', 'DOMAIN')
            AND (tags NOT LIKE '%crtsh%')
            AND value NOT LIKE '%.exe'
            AND value NOT LIKE '%.dll'
            ORDER BY created_at DESC LIMIT ?
        """, (limit,)).fetchall()
        return [r['value'] for r in rows]
    except:
        return []

def _get_unenriched_iocs(conn, limit=30):
    """Get IOCs not yet enriched by Pulsedive"""
    try:
        rows = conn.execute("""
            SELECT value, type FROM iocs
            WHERE tags NOT LIKE '%pulsedive%'
            AND type IN ('ip', 'IP', 'domain', 'DOMAIN', 'url', 'URL')
            ORDER BY created_at DESC LIMIT ?
        """, (limit,)).fetchall()
        return [(r['value'], r['type']) for r in rows]
    except:
        return []

# ─────────────────────────────────────────────
# PULSEDIVE AUTO-ENRICHER
# ─────────────────────────────────────────────

def _run_pulsedive():
    _status["pulsedive"]["status"] = "running"
    enriched = 0
    try:
        from modules.free_intel import pulsedive_lookup
        conn = get_db()
        iocs = _get_unenriched_iocs(conn, limit=20)

        for value, ioc_type in iocs:
            try:
                result = pulsedive_lookup(value)
                if result.get('success'):
                    risk = result.get('risk', 'unknown')
                    threats = ','.join(result.get('threats', []))
                    feeds = ','.join(result.get('feeds', []))

                    # Update tags and confidence based on Pulsedive risk
                    confidence_map = {'critical': 95, 'high': 85, 'medium': 70, 'low': 50, 'none': 30, 'unknown': 60}
                    new_confidence = confidence_map.get(risk, 60)

                    conn.execute("""
                        UPDATE iocs SET
                            tags = CASE WHEN tags IS NULL OR tags = ''
                                THEN 'pulsedive,' || ?
                                ELSE tags || ',pulsedive,' || ?
                            END,
                            confidence = MAX(confidence, ?),
                            last_seen = ?
                        WHERE value = ?
                    """, (risk, risk, new_confidence, _now(), value))

                    # If high risk, add threat tags
                    if risk in ('critical', 'high') and threats:
                        conn.execute("""
                            UPDATE iocs SET threat_actor = ?
                            WHERE value = ? AND (threat_actor IS NULL OR threat_actor = '')
                        """, (threats[:100], value))

                    enriched += 1
                    time.sleep(0.5)  # rate limit
            except:
                pass

        conn.commit()
        conn.close()
        print(f"[FreeIntel] Pulsedive enriched {enriched} IOCs")
    except Exception as e:
        print(f"[FreeIntel] Pulsedive error: {e}")

    _status["pulsedive"]["status"] = "idle"
    _status["pulsedive"]["last_run"] = _now()
    _status["pulsedive"]["last_count"] = enriched

# ─────────────────────────────────────────────
# CRT.SH AUTO-SUBDOMAIN FEEDER
# ─────────────────────────────────────────────

def _run_crtsh():
    _status["crtsh"]["status"] = "running"
    added = 0
    try:
        from modules.free_intel import crtsh_subdomains
        conn = get_db()
        domains = _get_domain_iocs(conn, limit=10)

        for domain in domains:
            try:
                result = crtsh_subdomains(domain)
                if result.get('success') and result.get('subdomains'):
                    for subdomain in result['subdomains'][:30]:
                        if subdomain != domain and len(subdomain) < 255:
                            added += _insert_ioc(
                                conn, subdomain, 'domain',
                                'freeintel:crtsh', 65,
                                f'crtsh,subdomain,parent:{domain}'
                            )
                    # Mark parent domain as crtsh-enriched
                    conn.execute("""
                        UPDATE iocs SET tags = CASE
                            WHEN tags IS NULL OR tags = '' THEN 'crtsh'
                            ELSE tags || ',crtsh'
                        END WHERE value = ?
                    """, (domain,))
                time.sleep(1)
            except:
                pass

        conn.commit()
        conn.close()
        print(f"[FreeIntel] CRT.sh added {added} subdomains")
    except Exception as e:
        print(f"[FreeIntel] CRT.sh error: {e}")

    _status["crtsh"]["status"] = "idle"
    _status["crtsh"]["last_run"] = _now()
    _status["crtsh"]["last_count"] = added

# ─────────────────────────────────────────────
# ZOOMEYE AUTO-FEEDER
# ─────────────────────────────────────────────

def _run_zoomeye():
    _status["zoomeye"]["status"] = "running"
    added = 0
    try:
        from modules.free_intel import zoomeye_search
        conn = get_db()
        keywords = _get_tracked_keywords(conn)

        # Search for vulnerable/exposed assets related to tracked keywords
        queries = []
        for kw in keywords[:5]:
            if 'CVE-' in kw:
                queries.append(f'vuln:"{kw}"')
            elif len(kw) > 3:
                queries.append(f'app:"{kw}"')

        # Always add these high-value queries
        queries += ['vuln:"CVE-2024"', 'app:cobalt-strike', 'title:"admin panel"']

        for query in queries[:8]:
            try:
                result = zoomeye_search(query, pagesize=10)
                if result.get('success'):
                    for item in result.get('results', []):
                        ip = item.get('ip', '')
                        if ip and re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', ip):
                            tags = f"zoomeye,port:{item.get('port','')},service:{item.get('service','')}"
                            added += _insert_ioc(
                                conn, ip, 'ip',
                                'freeintel:zoomeye', 70, tags
                            )
                time.sleep(2)
            except:
                pass

        conn.commit()
        conn.close()
        print(f"[FreeIntel] ZoomEye added {added} IPs")
    except Exception as e:
        print(f"[FreeIntel] ZoomEye error: {e}")

    _status["zoomeye"]["status"] = "idle"
    _status["zoomeye"]["last_run"] = _now()
    _status["zoomeye"]["last_count"] = added

# ─────────────────────────────────────────────
# FOFA AUTO-FEEDER
# ─────────────────────────────────────────────

def _run_fofa():
    _status["fofa"]["status"] = "running"
    added = 0
    try:
        from modules.free_intel import fofa_search
        conn = get_db()

        # High-value FOFA queries for threat intel
        queries = [
            ('title="CobaltStrike"', 'cobalt-strike,c2'),
            ('title="Metasploit"', 'metasploit,c2'),
            ('app="Cobalt-Strike-Beacon"', 'cobalt-strike,beacon,c2'),
            ('title="phishing"', 'phishing'),
            ('title="login" && app="fake"', 'phishing,fake-login'),
        ]

        for query, tags_str in queries[:4]:
            try:
                result = fofa_search(query, size=10, fields='ip,port,host,country')
                if result.get('success'):
                    for item in result.get('results', []):
                        ip = item.get('ip', '')
                        host = item.get('host', '')
                        if ip and re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', ip):
                            tags = f"fofa,{tags_str},country:{item.get('country','')}"
                            added += _insert_ioc(conn, ip, 'ip', 'freeintel:fofa', 72, tags)
                        if host and '.' in host and not re.match(r'^\d', host):
                            added += _insert_ioc(conn, host, 'domain', 'freeintel:fofa', 68, f'fofa,{tags_str}')
                time.sleep(2)
            except:
                pass

        conn.commit()
        conn.close()
        print(f"[FreeIntel] FOFA added {added} assets")
    except Exception as e:
        print(f"[FreeIntel] FOFA error: {e}")

    _status["fofa"]["status"] = "idle"
    _status["fofa"]["last_run"] = _now()
    _status["fofa"]["last_count"] = added

# ─────────────────────────────────────────────
# INTELX DARK WEB FEEDER
# ─────────────────────────────────────────────

def _run_intelx():
    _status["intelx"]["status"] = "running"
    added = 0
    try:
        from modules.free_intel import intelx_search
        conn = get_db()
        keywords = _get_tracked_keywords(conn)

        for kw in keywords[:3]:
            try:
                result = intelx_search(kw, buckets=['pastes', 'leaks.public'], limit=10)
                if result.get('success') and result.get('results'):
                    for rec in result['results']:
                        # Insert as dark web alert
                        try:
                            conn.execute("""
                                INSERT OR IGNORE INTO dw_chatter
                                (content, source, keyword, threat_level, created_at)
                                VALUES (?,?,?,?,?)
                            """, (
                                f"IntelX hit: {rec.get('name','')} ({rec.get('bucket','')})",
                                'freeintel:intelx',
                                kw,
                                'medium',
                                _now()
                            ))
                            added += 1
                        except:
                            # Try alternate dark web table
                            try:
                                conn.execute("""
                                    INSERT OR IGNORE INTO dw_paste_monitor
                                    (content, source, keyword, created_at)
                                    VALUES (?,?,?,?)
                                """, (
                                    f"IntelX: {rec.get('name','')} in {rec.get('bucket','')}",
                                    'freeintel:intelx',
                                    kw,
                                    _now()
                                ))
                                added += 1
                            except:
                                pass
                time.sleep(3)
            except:
                pass

        conn.commit()
        conn.close()
        print(f"[FreeIntel] IntelX added {added} dark web alerts")
    except Exception as e:
        print(f"[FreeIntel] IntelX error: {e}")

    _status["intelx"]["status"] = "idle"
    _status["intelx"]["last_run"] = _now()
    _status["intelx"]["last_count"] = added

# ─────────────────────────────────────────────
# SCHEDULER
# ─────────────────────────────────────────────

def _scheduler():
    last_run = {k: 0 for k in INTERVALS}
    print("[FreeIntel] Auto-feeder started — ZoomEye · FOFA · Pulsedive · IntelX · CRT.sh")

    # Run Pulsedive and CRT.sh immediately on start
    threading.Thread(target=_run_pulsedive, daemon=True).start()
    threading.Thread(target=_run_crtsh, daemon=True).start()

    while True:
        now = time.time()
        for key, interval in INTERVALS.items():
            if now - last_run[key] >= interval:
                last_run[key] = now
                runners = {
                    'pulsedive': _run_pulsedive,
                    'crtsh':     _run_crtsh,
                    'zoomeye':   _run_zoomeye,
                    'fofa':      _run_fofa,
                    'intelx':    _run_intelx,
                }
                runner = runners.get(key)
                if runner:
                    t = threading.Thread(target=runner, daemon=True, name=f"FreeIntel_{key}")
                    t.start()
        time.sleep(30)

def start():
    """Start the free intel auto-feeder background scheduler"""
    t = threading.Thread(target=_scheduler, daemon=True, name="FreeIntelFeeder")
    t.start()
    print("[FreeIntel] Auto-feeder scheduler started")

def get_status():
    """Get current status of all feeders"""
    return _status
