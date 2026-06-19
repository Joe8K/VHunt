"""
V Hunt — Extended Feed Collector v3.0
Sources: Feodo Tracker, URLhaus, ThreatFox, PhishTank, CIRCL MISP
All free, no API key required.
"""
import requests, sqlite3, json, time, hashlib
from datetime import datetime, timezone

DB = "/opt/vhunt/data/vhunt.db"
TIMEOUT = 20

def get_db():
    conn = sqlite3.connect(DB, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=10000")
    return conn

def _now(): return datetime.now(timezone.utc).isoformat()
def _hash(v): return hashlib.md5(v.encode()).hexdigest()[:16]

def _upsert_ioc(c, value, ioc_type, source, malware_family="", confidence=70, severity="HIGH"):
    try:
        c.execute("""INSERT OR IGNORE INTO iocs
            (value, type, source, malware_family, confidence, severity,
             first_seen, created_at)
            VALUES (?,?,?,?,?,?,?,?)""",
            (value, ioc_type, source, malware_family, confidence, severity,
             _now(), _now()))
        return c.rowcount > 0
    except Exception:
        return False

def fetch_feodo_tracker():
    """Feodo Tracker — botnet C2 IPs (free, no key)."""
    new = 0
    try:
        r = requests.get(
            "https://feodotracker.abuse.ch/downloads/ipblocklist.json",
            timeout=TIMEOUT)
        if r.status_code != 200:
            return {"source": "feodo", "new": 0, "error": f"HTTP {r.status_code}"}
        data = r.json()
        conn = get_db(); c = conn.cursor()
        for entry in data:
            ip     = entry.get("ip_address", "")
            port   = entry.get("port", "")
            family = entry.get("malware", "botnet")
            if ip:
                val = f"{ip}:{port}" if port else ip
                if _upsert_ioc(c, val, "ip", "feodo_tracker", family, 85, "HIGH"):
                    new += 1
        conn.commit(); conn.close()
        _update_feed_tracker("feodo_tracker", new)
        return {"source": "feodo_tracker", "new": new}
    except Exception as e:
        return {"source": "feodo_tracker", "new": 0, "error": str(e)}

def fetch_urlhaus():
    """URLhaus — malware URLs (free, abuse.ch)."""
    new = 0
    try:
        r = requests.get(
            "https://urlhaus-api.abuse.ch/v1/urls/recent/",
            timeout=TIMEOUT)
        if r.status_code != 200:
            return {"source": "urlhaus", "new": 0, "error": f"HTTP {r.status_code}"}
        data = r.json()
        urls = data.get("urls", [])
        conn = get_db(); c = conn.cursor()
        for entry in urls:
            url    = entry.get("url", "")
            family = entry.get("tags", ["malware"])[0] if entry.get("tags") else "malware"
            threat = entry.get("threat", "malware_download")
            if url:
                if _upsert_ioc(c, url, "url", "urlhaus", family, 80, "HIGH"):
                    new += 1
        conn.commit(); conn.close()
        _update_feed_tracker("urlhaus", new)
        return {"source": "urlhaus", "new": new, "total": len(urls)}
    except Exception as e:
        return {"source": "urlhaus", "new": 0, "error": str(e)}

def fetch_threatfox_feed():
    """ThreatFox — recent IOCs (free, abuse.ch)."""
    new = 0
    try:
        r = requests.post(
            "https://threatfox-api.abuse.ch/api/v1",
            json={"query": "get_iocs", "days": 1}, headers={"Content-Type": "application/json"},
            timeout=TIMEOUT)
        if r.status_code != 200:
            return {"source": "threatfox", "new": 0, "error": f"HTTP {r.status_code}"}
        data = r.json()
        if data.get("query_status") != "ok":
            return {"source": "threatfox", "new": 0}
        iocs = data.get("data", [])
        conn = get_db(); c = conn.cursor()
        for entry in iocs:
            val    = entry.get("ioc","")
            typ    = entry.get("ioc_type","domain").replace("url","url").replace("domain","domain").replace("ip:port","ip")
            family = entry.get("malware_printable","") or entry.get("malware","")
            conf   = min(int(entry.get("confidence_level", 70)), 100)
            if val:
                if _upsert_ioc(c, val, typ, "threatfox", family, conf, "HIGH"):
                    new += 1
        conn.commit(); conn.close()
        _update_feed_tracker("threatfox", new)
        return {"source": "threatfox", "new": new, "total": len(iocs)}
    except Exception as e:
        return {"source": "threatfox", "new": 0, "error": str(e)}

def fetch_phishtank():
    """PhishTank — phishing URLs (free)."""
    new = 0
    try:
        r = requests.get(
            "https://data.phishtank.com/data/online-valid.json",
            headers={"User-Agent": "VHunt-CTI/3.0"},
            timeout=30)
        if r.status_code != 200:
            return {"source": "phishtank", "new": 0, "error": f"HTTP {r.status_code}"}
        data = r.json()
        conn = get_db(); c = conn.cursor()
        for entry in data[:200]:  # limit to 200
            url = entry.get("url","")
            if url:
                if _upsert_ioc(c, url, "url", "phishtank", "phishing", 90, "HIGH"):
                    new += 1
        conn.commit(); conn.close()
        _update_feed_tracker("phishtank", new)
        return {"source": "phishtank", "new": new}
    except Exception as e:
        return {"source": "phishtank", "new": 0, "error": str(e)}

def fetch_circl_misp():
    """CIRCL MISP Warning Lists (free)."""
    new = 0
    try:
        r = requests.get(
            "https://raw.githubusercontent.com/MISP/misp-warninglists/main/lists/cisco-top1000/list.json",
            timeout=TIMEOUT)
        # Just a whitelist, not IOCs — skip and use malware galaxy instead
        r2 = requests.get(
            "https://raw.githubusercontent.com/MISP/misp-galaxy/main/clusters/ransomware.json",
            timeout=30)
        if r2.status_code == 200:
            data = r2.json()
            conn = get_db(); c = conn.cursor()
            values = data.get("values", [])
            for entry in values[:100]:
                name = entry.get("value","")
                # Extract domains/IPs from meta
                meta = entry.get("meta", {})
                refs = meta.get("refs", [])
                for ref in refs[:2]:
                    if "http" in ref:
                        if _upsert_ioc(c, ref, "url", "circl_misp", name, 65, "MEDIUM"):
                            new += 1
            conn.commit(); conn.close()
        _update_feed_tracker("circl_misp", new)
        return {"source": "circl_misp", "new": new}
    except Exception as e:
        return {"source": "circl_misp", "new": 0, "error": str(e)}

def _update_feed_tracker(feed_name, new_count):
    try:
        conn = get_db(); c = conn.cursor()
        c.execute("""INSERT INTO feed_tracker (feed_name, last_run, last_count, total_ingested)
            VALUES (?,?,?,?)
            ON CONFLICT(feed_name) DO UPDATE SET
                last_run=excluded.last_run,
                last_count=excluded.last_count,
                total_ingested=total_ingested+excluded.last_count,
                status='active', error=''""",
            (feed_name, _now(), new_count, new_count))
        conn.commit(); conn.close()
    except Exception: pass

def run_all_feeds():
    """Run all extended feeds."""
    results = []
    for fn in [fetch_feodo_tracker, fetch_urlhaus, fetch_threatfox_feed,
               fetch_phishtank, fetch_circl_misp]:
        try:
            r = fn()
            results.append(r)
            print(f"[Feed] {r.get('source','?')}: +{r.get('new',0)} new IOCs")
        except Exception as e:
            results.append({"error": str(e)})
        time.sleep(2)
    return results

def get_feed_stats():
    conn = get_db(); c = conn.cursor()
    rows = c.execute("SELECT * FROM feed_tracker ORDER BY last_run DESC").fetchall()
    conn.close()
    return [dict(r) for r in rows]
