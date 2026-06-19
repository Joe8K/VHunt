"""
V Hunt Auto-Updater — self-updating intelligence engine
Runs background threads that continuously refresh IOCs, CVEs, and news.
"""
import threading
import time
import sqlite3
import os
import requests
import json
from datetime import datetime, timezone

DB = "/opt/vhunt/data/vhunt.db"

_status = {
    "iocs":  {"last_run": None, "last_count": 0, "status": "idle", "next_run": None},
    "cves":  {"last_run": None, "last_count": 0, "status": "idle", "next_run": None},
    "news":  {"last_run": None, "last_count": 0, "status": "idle", "next_run": None},
    "started_at": datetime.now(timezone.utc).isoformat(),
}

def get_db():
    conn = sqlite3.connect(DB, timeout=30)
    conn.row_factory = sqlite3.Row
    return conn

def _now():
    return datetime.now(timezone.utc).isoformat()

# ── IOC Updater ────────────────────────────────────────────────────────────────
def _update_iocs():
    _status["iocs"]["status"] = "running"
    added = 0
    try:
        # Abuse.ch MalwareBazaar recent
        try:
            # DISABLED — mb.abuse.ch unreachable (DNS blocked)
            # REPLACEMENT: feodotracker.abuse.ch (works, no auth)
            try:
                r = requests.get('https://feodotracker.abuse.ch/downloads/ipblocklist.json', timeout=20)
                if r.status_code == 200:
                    _feo_conn = get_db()
                    _feo_c = _feo_conn.cursor()
                    for entry in r.json():
                        ip = entry.get('ip_address', '')
                        if not ip:
                            continue
                        try:
                            _feo_c.execute("""INSERT OR IGNORE INTO iocs
                                (value, type, source, confidence, first_seen, last_seen,
                                 tags, threat_actor, malware_family, created_at)
                                VALUES (?,?,?,?,?,?,?,?,?,?)""", (
                                ip,
                                'ip',
                                'feodotracker',
                                80,
                                _now(),
                                _now(),
                                json.dumps(['c2', 'botnet']),
                                '',
                                entry.get('malware', 'unknown'),
                                _now()
                            ))
                            added += _feo_c.rowcount
                        except Exception:
                            pass
                    _feo_conn.commit()
                    _feo_conn.close()
            except Exception as _fe:
                print(f'[AutoUpdate] Feodotracker error: {_fe}')
            # mb.abuse.ch disabled — feodotracker used instead above
            if False:
                pass
                if data.get("query_status") == "ok":
                    conn = get_db()
                    c = conn.cursor()
                    for item in data.get("data", [])[:50]:
                        try:
                            c.execute("""INSERT OR IGNORE INTO iocs
                                (value, type, source, confidence, first_seen, last_seen,
                                 tags, threat_actor, malware_family, created_at)
                                VALUES (?,?,?,?,?,?,?,?,?,?)""", (
                                item.get("sha256_hash", ""),
                                "filehash-sha256",
                                "MalwareBazaar",
                                80,
                                item.get("first_seen", _now()),
                                item.get("last_seen", _now()),
                                json.dumps(item.get("tags") or []),
                                item.get("reporter", ""),
                                item.get("signature", ""),
                                _now()
                            ))
                            added += c.rowcount
                        except Exception:
                            pass
                    conn.commit()
                    conn.close()
        except Exception as e:
            print(f"[AutoUpdate] MalwareBazaar error: {e}")

        # OTX AlienVault free pulses (no key needed for public)
        try:
            r = requests.get("https://otx.alienvault.com/api/v1/pulses/subscribed",
                headers={"X-OTX-API-KEY": os.getenv("OTX_API_KEY","")},
                timeout=20)
            if r.status_code == 200:
                data = r.json()
                conn = get_db()
                c = conn.cursor()
                for pulse in data.get("results",[])[:10]:
                    for ind in pulse.get("indicators",[])[:20]:
                        try:
                            c.execute("""INSERT OR IGNORE INTO iocs
                                (value, type, source, confidence, first_seen, created_at, tags, malware_family)
                                VALUES (?,?,?,?,?,?,?,?)""", (
                                ind.get("indicator",""),
                                ind.get("type","unknown"),
                                "OTX-AlienVault",
                                75,
                                ind.get("created",""),
                                _now(),
                                "",
                                pulse.get("name","")[:50],
                            ))
                            added += c.rowcount
                        except: pass
                conn.commit()
                conn.close()
        except Exception as e:
            print(f"[AutoUpdate] OTX error: {e}")

        # URLhaus recent URLs
        try:
            r = requests.get("https://urlhaus-api.abuse.ch/v1/urls/recent/limit/50/",
                timeout=20)
            if r.status_code == 200:
                data = r.json()
                conn = get_db()
                c = conn.cursor()
                for item in data.get("urls", [])[:50]:
                    try:
                        c.execute("""INSERT OR IGNORE INTO iocs
                            (value, type, source, confidence, first_seen, last_seen,
                             tags, threat_actor, malware_family, created_at)
                            VALUES (?,?,?,?,?,?,?,?,?,?)""", (
                            item.get("url", ""),
                            "url",
                            "URLhaus",
                            75,
                            item.get("date_added", _now()),
                            _now(),
                            json.dumps(item.get("tags") or []),
                            "",
                            item.get("url_info", {}).get("payload", {}).get("signature", "") if isinstance(item.get("url_info"), dict) else "",
                            _now()
                        ))
                        added += c.rowcount
                    except Exception:
                        pass
                conn.commit()
                conn.close()
        except Exception as e:
            print(f"[AutoUpdate] URLhaus error: {e}")

        _status["iocs"].update({
            "last_run": _now(), "last_count": added,
            "status": "ok", "next_run": None
        })
        print(f"[AutoUpdate] IOCs: +{added} new")
    except Exception as e:
        _status["iocs"]["status"] = f"error: {e}"
        print(f"[AutoUpdate] IOC error: {e}")

# ── CVE Updater ────────────────────────────────────────────────────────────────
def _update_cves():
    _status["cves"]["status"] = "running"
    added = 0
    try:
        NVD_KEY = os.getenv("NVD_API_KEY", "")
        headers = {"apiKey": NVD_KEY} if NVD_KEY else {}
        r = requests.get(
            "https://services.nvd.nist.gov/rest/json/cves/2.0",
            params={"resultsPerPage": 20, "startIndex": 0},
            headers=headers, timeout=20
        )
        if r.status_code == 200:
            data = r.json()
            conn = get_db()
            c = conn.cursor()
            for item in data.get("vulnerabilities", []):
                cve = item.get("cve", {})
                cve_id = cve.get("id", "")
                desc = ""
                for d in cve.get("descriptions", []):
                    if d.get("lang") == "en":
                        desc = d.get("value", "")
                        break
                metrics = cve.get("metrics", {})
                cvss = 0.0
                for key in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
                    if key in metrics and metrics[key]:
                        cvss = metrics[key][0].get("cvssData", {}).get("baseScore", 0.0)
                        break
                severity = "CRITICAL" if cvss >= 9 else "HIGH" if cvss >= 7 else "MEDIUM" if cvss >= 4 else "LOW"
                try:
                    c.execute("""INSERT OR IGNORE INTO vulnerabilities
                        (cve_id, description, severity, cvss_score, published_date, created_at)
                        VALUES (?,?,?,?,?,?)""", (
                        cve_id, desc, severity, cvss,
                        cve.get("published", _now()), _now()
                    ))
                    added += c.rowcount
                except Exception:
                    pass
            conn.commit()
            conn.close()
        # CISA KEV — free, no key needed
        try:
            r = requests.get("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", timeout=15)
            if r.status_code == 200:
                data = r.json()
                conn = get_db()
                c = conn.cursor()
                for v in data.get("vulnerabilities",[])[:50]:
                    try:
                        c.execute("""INSERT OR IGNORE INTO vulnerabilities
                            (cve_id, description, severity, published_date, created_at)
                            VALUES (?,?,?,?,?)""", (
                            v.get("cveID",""),
                            v.get("shortDescription","") + " [CISA KEV - Actively Exploited]",
                            "CRITICAL",
                            v.get("dateAdded",""),
                            _now(),
                        ))
                        added += c.rowcount
                    except: pass
                conn.commit()
                conn.close()
        except Exception as e:
            print(f"[AutoUpdate] CISA KEV error: {e}")

        _status["cves"].update({
            "last_run": _now(), "last_count": added,
            "status": "ok", "next_run": None
        })
        print(f"[AutoUpdate] CVEs: +{added} new")
    except Exception as e:
        _status["cves"]["status"] = f"error: {e}"
        print(f"[AutoUpdate] CVE error: {e}")

# ── News Updater ───────────────────────────────────────────────────────────────
def _update_news():
    _status["news"]["status"] = "running"
    added = 0
    try:
        feeds = [
            "https://feeds.feedburner.com/TheHackersNews",
            "https://www.bleepingcomputer.com/feed/",
            "https://krebsonsecurity.com/feed/",
            "https://www.darkreading.com/rss.xml",
            "https://threatpost.com/feed/",
            "https://isc.sans.edu/rssfeed.xml",
            "https://www.cisecurity.org/feed/advisories",
            "https://feeds.feedburner.com/securityweek",
            "https://www.schneier.com/feed/atom/",
            "https://cybersecuritynews.com/feed/",
        ]
        import xml.etree.ElementTree as ET
        conn = get_db()
        c = conn.cursor()
        for feed_url in feeds:
            try:
                r = requests.get(feed_url, timeout=10,
                    headers={"User-Agent": "VHunt/1.8.1 CTI Feed Reader"})
                if r.status_code != 200:
                    continue
                root = ET.fromstring(r.content)
                ns = {'atom': 'http://www.w3.org/2005/Atom'}
                # RSS
                for item in root.findall('.//item')[:10]:
                    title = item.findtext('title', '').strip()
                    url   = item.findtext('link', '').strip()
                    pub   = item.findtext('pubDate', _now()).strip()
                    desc  = item.findtext('description', '').strip()[:500]
                    if not title or not url:
                        continue
                    try:
                        c.execute("""INSERT OR IGNORE INTO news_feed
                            (title, url, summary, source, published, fetched_at)
                            VALUES (?,?,?,?,?,?)""", (
                            title, url, desc,
                            feed_url.split('/')[2],
                            pub, _now()
                        ))
                        added += c.rowcount
                    except Exception:
                        pass
            except Exception as e:
                print(f"[AutoUpdate] Feed {feed_url} error: {e}")
        conn.commit()
        conn.close()
        _status["news"].update({
            "last_run": _now(), "last_count": added,
            "status": "ok", "next_run": None
        })
        print(f"[AutoUpdate] News: +{added} new articles")
    except Exception as e:
        _status["news"]["status"] = f"error: {e}"
        print(f"[AutoUpdate] News error: {e}")

# ── Scheduler ──────────────────────────────────────────────────────────────────
def _scheduler():
    INTERVALS = {
        "iocs": 1800,   # 30 min
        "cves": 3600,   # 1 hour
        "news": 7200,   # 2 hours
    }
    RUNNERS = {
        "iocs": _update_iocs,
        "cves": _update_cves,
        "news": _update_news,
    }
    last_run = {k: 0 for k in INTERVALS}

    print("[AutoUpdate] Scheduler started")
    # Run all immediately on startup
    for key, fn in RUNNERS.items():
        try:
            fn()
        except Exception as e:
            print(f"[AutoUpdate] Initial {key} run failed: {e}")
        last_run[key] = time.time()

    while True:
        time.sleep(60)
        now = time.time()
        for key, interval in INTERVALS.items():
            if now - last_run[key] >= interval:
                print(f"[AutoUpdate] Running scheduled {key} update...")
                try:
                    RUNNERS[key]()
                except Exception as e:
                    print(f"[AutoUpdate] {key} error: {e}")
                last_run[key] = now
                time.sleep(15)  # stagger DB writes between updates

def start_auto_updater():
    """Call this from app.py to start the background updater."""
    t = threading.Thread(target=_scheduler, daemon=True, name="VHuntAutoUpdater")
    t.start()
    print("[AutoUpdate] Background updater started (IOCs:30m, CVEs:1h, News:2h)")

def get_status():
    """Returns current updater status for the API."""
    return _status


# ── Intel Module Schedulers ────────────────────────────────────────
try:
    import sys as _sys2
    if '/opt/vhunt/modules' not in _sys2.path:
        _sys2.path.insert(0, '/opt/vhunt/modules')

    from credential_leak_monitor import run_scan_all_orgs as _cl_auto
    from brand_lookalike_monitor import run_scan_all_orgs as _bl_auto
    from secret_scanner import run_scan_all_orgs as _ss_auto

    import schedule as _intel_schedule
    _intel_schedule.every(2).hours.do(_cl_auto)
    _intel_schedule.every(6).hours.do(_bl_auto)
    _intel_schedule.every(1).hours.do(_ss_auto)

    import logging as _il
    _il.getLogger(__name__).info(
        '[IntelModules] Schedulers registered: '
        'CredLeak(2h) BrandMonitor(6h) SecretScanner(1h)'
    )
except Exception as _e:
    import logging as _il
    _il.getLogger(__name__).error(f'[IntelModules] Scheduler error: {_e}')


# ── AI Security Module Schedulers ─────────────────────────────────────
try:
    import sys as _sys3
    import schedule as _ai_schedule
    if '/opt/vhunt/modules' not in _sys3.path:
        _sys3.path.insert(0, '/opt/vhunt/modules')

    from prompt_injection_monitor import run_scan as _pi_auto
    from shadow_ai_discovery      import run_scan as _sa_auto
    from ai_model_abuse           import run_scan as _am_auto
    from agentic_risk_tracker     import run_scan as _ar_auto

    _ai_schedule.every(1).hours.do(_pi_auto)
    _ai_schedule.every(6).hours.do(_sa_auto)
    _ai_schedule.every(4).hours.do(_am_auto)
    _ai_schedule.every(4).hours.do(_ar_auto)

    import logging as _ail2
    _ail2.getLogger(__name__).info(
        '[AIModules] Schedulers registered: '
        'PromptInjection(1h) ShadowAI(6h) ModelAbuse(4h) AgenticRisk(4h)'
    )
except Exception as _e2:
    import logging as _ail2
    _ail2.getLogger(__name__).error(f'[AIModules] Scheduler error: {_e2}')


# ── AI Credential Leak Scheduler ──────────────────────────────────────
try:
    import sys as _sys4, schedule as _acs
    if '/opt/vhunt/modules' not in _sys4.path:
        _sys4.path.insert(0, '/opt/vhunt/modules')
    from ai_credential_monitor import run_scan as _ac_auto, init_validation_queue as _ac_vq
    _ac_vq()
    _acs.every(2).hours.do(_ac_auto)
    import logging as _acl2
    _acl2.getLogger(__name__).info('[AICredLeak] Scheduler: every 2h')
except Exception as _e3:
    import logging as _acl2
    _acl2.getLogger(__name__).error(f'[AICredLeak] Scheduler error: {_e3}')

# ── SOCINT Scheduler ──────────────────────────────────────────────────
try:
    import sys as _sys_sc, schedule as _sc_sched
    if '/opt/vhunt/modules' not in _sys_sc.path:
        _sys_sc.path.insert(0, '/opt/vhunt/modules')
    if '/opt/vhunt' not in _sys_sc.path:
        _sys_sc.path.insert(0, '/opt/vhunt')
    import sqlite3 as _sc_sq3

    def _run_socint():
        try:
            from modules.socint_collector import (
                collect_rss, collect_bluesky, collect_mastodon, init_db
            )
            conn = _sc_sq3.connect('/opt/vhunt/data/vhunt.db', timeout=30)
            conn.row_factory = _sc_sq3.Row
            init_db()
            collect_rss(conn, limit=50)
            collect_bluesky(conn, limit=30)
            collect_mastodon(conn, limit=30)
            conn.commit()
            conn.close()
        except Exception as _e:
            import logging; logging.getLogger(__name__).error(f'[SOCINT] Auto collect error: {_e}')

    _sc_sched.every(1).hours.do(_run_socint)
    import logging as _scl
    _scl.getLogger(__name__).info('[SOCINT] Scheduler: every 1h')
except Exception as _e:
    import logging as _scl
    _scl.getLogger(__name__).error(f'[SOCINT] Scheduler error: {_e}')
