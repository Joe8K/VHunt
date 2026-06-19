"""
V Hunt — Multi-tenant Target Profiles
Per-org configuration with custom thresholds, watchlists, and MSSP dashboard.
"""
import os
import json
import sqlite3
import yaml
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

DB_PATH    = "/opt/vhunt/data/vhunt.db"
YAML_PATH  = "/opt/vhunt/config/targets.yaml"

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_tables():
    conn = get_db()
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS org_profiles (
            id               INTEGER PRIMARY KEY AUTOINCREMENT,
            name             TEXT NOT NULL UNIQUE,
            sector           TEXT DEFAULT '',
            description      TEXT DEFAULT '',
            domains          TEXT DEFAULT '[]',
            ip_ranges        TEXT DEFAULT '[]',
            emails           TEXT DEFAULT '[]',
            keywords         TEXT DEFAULT '[]',
            watchlist_actors TEXT DEFAULT '[]',
            watchlist_malware TEXT DEFAULT '[]',
            watchlist_ttps   TEXT DEFAULT '[]',
            alert_threshold  TEXT DEFAULT 'MEDIUM',
            min_confidence   INTEGER DEFAULT 50,
            notify_telegram  INTEGER DEFAULT 0,
            notify_slack     INTEGER DEFAULT 0,
            telegram_chat_id TEXT DEFAULT '',
            slack_webhook    TEXT DEFAULT '',
            enabled          INTEGER DEFAULT 1,
            risk_score       INTEGER DEFAULT 0,
            total_hits       INTEGER DEFAULT 0,
            last_checked     TEXT,
            created_at       TEXT DEFAULT (datetime('now')),
            updated_at       TEXT DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS org_hits (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            org_id       INTEGER NOT NULL,
            ioc_value    TEXT,
            ioc_type     TEXT,
            ioc_source   TEXT,
            match_type   TEXT,
            severity     TEXT DEFAULT 'MEDIUM',
            threat_actor TEXT,
            malware_family TEXT,
            confidence   INTEGER DEFAULT 50,
            notified     INTEGER DEFAULT 0,
            created_at   TEXT DEFAULT (datetime('now')),
            FOREIGN KEY(org_id) REFERENCES org_profiles(id)
        );
    """)
    conn.commit()
    conn.close()

# ── CRUD ──────────────────────────────────────────────────────────────────────

def _j(val):
    if isinstance(val, list): return json.dumps(val)
    if isinstance(val, str):
        try: return json.dumps(json.loads(val))
        except: return json.dumps([v.strip() for v in val.split(",") if v.strip()])
    return json.dumps([])

def add_org(name: str, sector: str = "", description: str = "",
            domains: list = [], ip_ranges: list = [], emails: list = [],
            keywords: list = [], watchlist_actors: list = [],
            watchlist_malware: list = [], watchlist_ttps: list = [],
            alert_threshold: str = "MEDIUM", min_confidence: int = 50) -> int:
    init_tables()
    conn = get_db()
    cur = conn.execute("""
        INSERT OR REPLACE INTO org_profiles
        (name, sector, description, domains, ip_ranges, emails, keywords,
         watchlist_actors, watchlist_malware, watchlist_ttps,
         alert_threshold, min_confidence)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
    """, (name, sector, description,
          _j(domains), _j(ip_ranges), _j(emails), _j(keywords),
          _j(watchlist_actors), _j(watchlist_malware), _j(watchlist_ttps),
          alert_threshold, min_confidence))
    conn.commit()
    oid = cur.lastrowid
    conn.close()
    return oid

def list_orgs() -> List[Dict]:
    init_tables()
    conn = get_db()
    rows = conn.execute("SELECT * FROM org_profiles ORDER BY name").fetchall()
    conn.close()
    orgs = []
    for r in rows:
        o = dict(r)
        for f in ["domains","ip_ranges","emails","keywords",
                  "watchlist_actors","watchlist_malware","watchlist_ttps"]:
            try: o[f] = json.loads(o[f] or "[]")
            except: o[f] = []
        orgs.append(o)
    return orgs

def get_org(org_id: int) -> Optional[Dict]:
    init_tables()
    conn = get_db()
    row = conn.execute("SELECT * FROM org_profiles WHERE id=?", (org_id,)).fetchone()
    conn.close()
    if not row: return None
    o = dict(row)
    for f in ["domains","ip_ranges","emails","keywords",
              "watchlist_actors","watchlist_malware","watchlist_ttps"]:
        try: o[f] = json.loads(o[f] or "[]")
        except: o[f] = []
    return o

def update_org(org_id: int, **kwargs) -> bool:
    init_tables()
    list_fields = ["domains","ip_ranges","emails","keywords",
                   "watchlist_actors","watchlist_malware","watchlist_ttps"]
    updates, vals = [], []
    for k, v in kwargs.items():
        if k in list_fields:
            updates.append(f"{k}=?"); vals.append(_j(v))
        else:
            updates.append(f"{k}=?"); vals.append(v)
    if not updates: return False
    updates.append("updated_at=datetime('now')")
    vals.append(org_id)
    conn = get_db()
    conn.execute(f"UPDATE org_profiles SET {','.join(updates)} WHERE id=?", vals)
    conn.commit()
    conn.close()
    return True

def delete_org(org_id: int):
    conn = get_db()
    conn.execute("DELETE FROM org_hits WHERE org_id=?", (org_id,))
    conn.execute("DELETE FROM org_profiles WHERE id=?", (org_id,))
    conn.commit()
    conn.close()

# ── IOC matching ──────────────────────────────────────────────────────────────

SEVERITY_MAP = {"LOW":1, "MEDIUM":2, "HIGH":3, "CRITICAL":4}

def _sev(confidence: int, threshold: str) -> str:
    if confidence >= 90: return "CRITICAL"
    if confidence >= 75: return "HIGH"
    if confidence >= 50: return "MEDIUM"
    return "LOW"

def check_org(org_id: int, hours: int = 24) -> Dict:
    """Check recent IOCs against a specific org profile."""
    init_tables()
    org = get_org(org_id)
    if not org: return {"error": "Org not found"}

    conn = get_db()
    rows = conn.execute("""
        SELECT id, value, type, source, confidence, threat_actor,
               malware_family, mitre_techniques, campaign, tags
        FROM iocs
        WHERE is_stale = 0
        AND created_at >= datetime('now', ?)
        ORDER BY created_at DESC LIMIT 5000
    """, (f"-{hours} hours",)).fetchall()

    hits     = []
    new_hits = 0
    threshold_level = SEVERITY_MAP.get(org["alert_threshold"], 2)

    for row in rows:
        ioc = dict(row)
        matched = False
        match_type = ""

        # Domain match
        for d in org["domains"]:
            if d and d.lower() in (ioc["value"] or "").lower():
                matched = True; match_type = "domain"; break

        # IP match
        if not matched:
            for ip in org["ip_ranges"]:
                if ip and ip.split("/")[0] in (ioc["value"] or ""):
                    matched = True; match_type = "ip_range"; break

        # Email match
        if not matched:
            for em in org["emails"]:
                if em and em.lower() in (ioc["value"] or "").lower():
                    matched = True; match_type = "email"; break

        # Keyword match
        if not matched:
            ioc_str = " ".join(filter(None, [
                ioc["value"], ioc["threat_actor"],
                ioc["malware_family"], ioc["tags"], ioc["campaign"]
            ])).lower()
            for kw in org["keywords"]:
                if kw and kw.lower() in ioc_str:
                    matched = True; match_type = "keyword"; break

        # Watchlist actor match
        if not matched:
            for actor in org["watchlist_actors"]:
                if actor and actor.lower() in (ioc["threat_actor"] or "").lower():
                    matched = True; match_type = "watchlist_actor"; break

        # Watchlist malware match
        if not matched:
            for mal in org["watchlist_malware"]:
                if mal and mal.lower() in (ioc["malware_family"] or "").lower():
                    matched = True; match_type = "watchlist_malware"; break

        if not matched: continue
        if (ioc["confidence"] or 0) < org["min_confidence"]: continue

        sev = _sev(ioc["confidence"] or 50, org["alert_threshold"])
        if SEVERITY_MAP.get(sev, 0) < threshold_level: continue

        # Check if already recorded
        existing = conn.execute("""
            SELECT id FROM org_hits WHERE org_id=? AND ioc_value=?
            AND created_at >= datetime('now', '-7 days')
        """, (org_id, ioc["value"])).fetchone()

        if not existing:
            conn.execute("""
                INSERT INTO org_hits
                (org_id, ioc_value, ioc_type, ioc_source, match_type,
                 severity, threat_actor, malware_family, confidence)
                VALUES (?,?,?,?,?,?,?,?,?)
            """, (org_id, ioc["value"], ioc["type"], ioc["source"],
                  match_type, sev, ioc["threat_actor"],
                  ioc["malware_family"], ioc["confidence"]))
            new_hits += 1

        hits.append({
            "ioc": ioc["value"], "type": ioc["type"],
            "source": ioc["source"], "match_type": match_type,
            "severity": sev, "threat_actor": ioc["threat_actor"],
            "malware_family": ioc["malware_family"],
            "confidence": ioc["confidence"],
        })

    # Update org stats
    conn.execute("""
        UPDATE org_profiles
        SET total_hits = total_hits + ?,
            last_checked = datetime('now'),
            risk_score = MIN(100, risk_score + ?)
        WHERE id=?
    """, (new_hits, min(new_hits * 5, 30), org_id))
    conn.commit()
    conn.close()

    return {
        "org": org["name"], "org_id": org_id,
        "hits": len(hits), "new_hits": new_hits,
        "matches": hits[:50],
        "risk_score": org["risk_score"] + min(new_hits * 5, 30)
    }

def check_all_orgs(hours: int = 24) -> List[Dict]:
    """Check all enabled orgs."""
    orgs = list_orgs()
    return [check_org(o["id"], hours) for o in orgs if o.get("enabled")]

def get_org_hits(org_id: int = None, limit: int = 100) -> List[Dict]:
    init_tables()
    conn = get_db()
    if org_id:
        rows = conn.execute("""
            SELECT h.*, o.name as org_name FROM org_hits h
            JOIN org_profiles o ON h.org_id = o.id
            WHERE h.org_id=? ORDER BY h.created_at DESC LIMIT ?
        """, (org_id, limit)).fetchall()
    else:
        rows = conn.execute("""
            SELECT h.*, o.name as org_name FROM org_hits h
            JOIN org_profiles o ON h.org_id = o.id
            ORDER BY h.created_at DESC LIMIT ?
        """, (limit,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]

def import_from_yaml() -> int:
    """Import existing targets.yaml orgs into DB."""
    try:
        with open(YAML_PATH) as f:
            data = yaml.safe_load(f) or {}
    except Exception:
        return 0
    count = 0
    for org in data.get("organizations", []):
        try:
            add_org(
                name=org.get("name","Unknown"),
                sector=org.get("sector",""),
                domains=org.get("domains",[]),
                ip_ranges=org.get("ip_ranges",[]),
                emails=org.get("emails",[]),
                keywords=org.get("keywords",[]),
                alert_threshold=org.get("alert_threshold","MEDIUM"),
            )
            count += 1
        except Exception:
            pass
    return count

def get_dashboard_stats() -> Dict:
    init_tables()
    conn = get_db()
    total_orgs  = conn.execute("SELECT COUNT(*) FROM org_profiles").fetchone()[0]
    active_orgs = conn.execute("SELECT COUNT(*) FROM org_profiles WHERE enabled=1").fetchone()[0]
    total_hits  = conn.execute("SELECT COUNT(*) FROM org_hits").fetchone()[0]
    critical    = conn.execute("SELECT COUNT(*) FROM org_hits WHERE severity='CRITICAL'").fetchone()[0]
    high        = conn.execute("SELECT COUNT(*) FROM org_hits WHERE severity='HIGH'").fetchone()[0]
    top_orgs    = conn.execute("""
        SELECT o.name, o.sector, o.risk_score, o.total_hits, o.last_checked
        FROM org_profiles o ORDER BY o.risk_score DESC LIMIT 5
    """).fetchall()
    conn.close()
    return {
        "total_orgs": total_orgs, "active_orgs": active_orgs,
        "total_hits": total_hits, "critical": critical, "high": high,
        "top_orgs": [dict(r) for r in top_orgs]
    }
