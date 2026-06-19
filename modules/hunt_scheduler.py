"""
V Hunt — Scheduled Hunt Automation
Auto-runs threat hunting queries on a schedule and alerts on hits.
"""
import os
import json
import sqlite3
import requests
from datetime import datetime, timezone
from typing import Dict, List, Optional

DB_PATH = "/opt/vhunt/data/vhunt.db"

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_hunt_tables():
    """Create hunt scheduler tables if not exist."""
    conn = get_db()
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS hunt_schedules (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            name        TEXT NOT NULL,
            description TEXT,
            query       TEXT NOT NULL,
            query_type  TEXT DEFAULT 'sigma',
            frequency   TEXT DEFAULT 'daily',
            last_run    TEXT,
            next_run    TEXT,
            enabled     INTEGER DEFAULT 1,
            alert_on_hit INTEGER DEFAULT 1,
            hit_count   INTEGER DEFAULT 0,
            created_at  TEXT DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS hunt_results (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            schedule_id INTEGER NOT NULL,
            run_at      TEXT DEFAULT (datetime('now')),
            status      TEXT DEFAULT 'ok',
            hits        INTEGER DEFAULT 0,
            matched_iocs TEXT,
            summary     TEXT,
            raw_output  TEXT,
            FOREIGN KEY(schedule_id) REFERENCES hunt_schedules(id)
        );
    """)
    conn.commit()
    conn.close()

# ── Schedule CRUD ─────────────────────────────────────────────────────────────

def add_schedule(name: str, query: str, description: str = "",
                 query_type: str = "keyword", frequency: str = "daily",
                 alert_on_hit: bool = True) -> int:
    init_hunt_tables()
    conn = get_db()
    cur = conn.execute("""
        INSERT INTO hunt_schedules (name, description, query, query_type, frequency, alert_on_hit, next_run)
        VALUES (?, ?, ?, ?, ?, ?, datetime('now'))
    """, (name, description, query, query_type, frequency, int(alert_on_hit)))
    conn.commit()
    new_id = cur.lastrowid
    conn.close()
    return new_id

def list_schedules() -> List[Dict]:
    init_hunt_tables()
    conn = get_db()
    rows = conn.execute("SELECT * FROM hunt_schedules ORDER BY created_at DESC").fetchall()
    conn.close()
    return [dict(r) for r in rows]

def toggle_schedule(schedule_id: int, enabled: bool):
    conn = get_db()
    conn.execute("UPDATE hunt_schedules SET enabled = ? WHERE id = ?",
                 (int(enabled), schedule_id))
    conn.commit()
    conn.close()

def delete_schedule(schedule_id: int):
    conn = get_db()
    conn.execute("DELETE FROM hunt_results WHERE schedule_id = ?", (schedule_id,))
    conn.execute("DELETE FROM hunt_schedules WHERE id = ?", (schedule_id,))
    conn.commit()
    conn.close()

def get_results(schedule_id: int = None, limit: int = 200) -> List[Dict]:
    init_hunt_tables()
    conn = get_db()
    if schedule_id:
        rows = conn.execute("""
            SELECT r.*, s.name as schedule_name
            FROM hunt_results r
            JOIN hunt_schedules s ON r.schedule_id = s.id
            WHERE r.schedule_id = ?
            ORDER BY r.run_at DESC LIMIT ?
        """, (schedule_id, limit)).fetchall()
    else:
        rows = conn.execute("""
            SELECT r.*, s.name as schedule_name
            FROM hunt_results r
            JOIN hunt_schedules s ON r.schedule_id = s.id
            ORDER BY r.run_at DESC LIMIT ?
        """, (limit,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]

# ── Hunt execution ────────────────────────────────────────────────────────────

def _run_hunt_query(query: str, query_type: str) -> Dict:
    """
    Execute a hunt query against the V Hunt IOC database.
    Supports: keyword, ip, domain, hash, actor, mitre, regex
    """
    conn = get_db()
    hits = []
    query_lower = query.lower().strip()

    try:
        if query_type == "ip":
            rows = conn.execute("""
                SELECT value, type, source, threat_actor, confidence, malware_family
                FROM iocs WHERE type IN ('ip','ipv4','ipv6')
                AND value LIKE ? AND is_stale = 0 LIMIT 50
            """, (f"%{query}%",)).fetchall()
            hits = [dict(r) for r in rows]

        elif query_type == "domain":
            rows = conn.execute("""
                SELECT value, type, source, threat_actor, confidence, malware_family
                FROM iocs WHERE type = 'domain'
                AND value LIKE ? AND is_stale = 0 LIMIT 50
            """, (f"%{query}%",)).fetchall()
            hits = [dict(r) for r in rows]

        elif query_type == "hash":
            rows = conn.execute("""
                SELECT value, type, source, threat_actor, confidence, malware_family
                FROM iocs WHERE type IN ('md5','sha1','sha256','hash')
                AND value LIKE ? AND is_stale = 0 LIMIT 50
            """, (f"%{query}%",)).fetchall()
            hits = [dict(r) for r in rows]

        elif query_type == "actor":
            rows = conn.execute("""
                SELECT value, type, source, threat_actor, confidence, malware_family
                FROM iocs WHERE LOWER(threat_actor) LIKE ? AND is_stale = 0 LIMIT 50
            """, (f"%{query_lower}%",)).fetchall()
            hits = [dict(r) for r in rows]

        elif query_type == "mitre":
            rows = conn.execute("""
                SELECT value, type, source, threat_actor, confidence, mitre_techniques
                FROM iocs WHERE LOWER(mitre_techniques) LIKE ? AND is_stale = 0 LIMIT 50
            """, (f"%{query_lower}%",)).fetchall()
            hits = [dict(r) for r in rows]

        elif query_type == "malware":
            rows = conn.execute("""
                SELECT value, type, source, threat_actor, confidence, malware_family
                FROM iocs WHERE LOWER(malware_family) LIKE ? AND is_stale = 0 LIMIT 50
            """, (f"%{query_lower}%",)).fetchall()
            hits = [dict(r) for r in rows]

        else:  # keyword — search across all text fields
            rows = conn.execute("""
                SELECT value, type, source, threat_actor, confidence, malware_family
                FROM iocs WHERE (
                    LOWER(value) LIKE ? OR
                    LOWER(threat_actor) LIKE ? OR
                    LOWER(malware_family) LIKE ? OR
                    LOWER(tags) LIKE ? OR
                    LOWER(campaign) LIKE ?
                ) AND is_stale = 0 LIMIT 50
            """, (f"%{query_lower}%",)*5).fetchall()
            hits = [dict(r) for r in rows]

    except Exception as e:
        conn.close()
        return {"hits": 0, "matched_iocs": [], "error": str(e)}

    conn.close()
    return {
        "hits": len(hits),
        "matched_iocs": hits[:100],
        "error": None
    }

def _send_alert(schedule_name: str, hits: int, matched: list):
    """Send Telegram alert if configured."""
    token   = os.getenv("TELEGRAM_BOT_TOKEN", "")
    chat_id = os.getenv("TELEGRAM_CHAT_ID", "")
    if not token or not chat_id:
        return

    sample = "\n".join([f"• {m.get('value','?')} ({m.get('type','?')})"
                        for m in matched[:5]])
    msg = (
        f"🎯 *V Hunt — Hunt Alert*\n\n"
        f"*Schedule:* {schedule_name}\n"
        f"*Hits:* {hits}\n\n"
        f"*Sample matches:*\n{sample}\n\n"
        f"_V Hunt CTI Platform_"
    )
    try:
        requests.post(
            f"https://api.telegram.org/bot{token}/sendMessage",
            json={"chat_id": chat_id, "text": msg, "parse_mode": "Markdown"},
            timeout=5
        )
    except Exception:
        pass

def run_schedule(schedule_id: int) -> Dict:
    """Run a single hunt schedule and store results."""
    init_hunt_tables()
    conn = get_db()
    row = conn.execute("SELECT * FROM hunt_schedules WHERE id = ?",
                       (schedule_id,)).fetchone()
    conn.close()

    if not row:
        return {"error": "Schedule not found"}

    sched  = dict(row)
    result = _run_hunt_query(sched["query"], sched["query_type"])
    hits   = result.get("hits", 0)
    matched = result.get("matched_iocs", [])

    # Store result
    conn = get_db()
    conn.execute("""
        INSERT INTO hunt_results (schedule_id, hits, matched_iocs, summary, status)
        VALUES (?, ?, ?, ?, ?)
    """, (
        schedule_id, hits,
        json.dumps(matched),
        f"{hits} IOC matches found for query: {sched['query'][:80]}",
        "ok" if not result.get("error") else "error"
    ))
    conn.execute("""
        UPDATE hunt_schedules
        SET last_run = datetime('now'),
            hit_count = hit_count + ?,
            next_run = CASE frequency
                WHEN 'hourly' THEN datetime('now', '+1 hour')
                WHEN 'daily'  THEN datetime('now', '+1 day')
                WHEN 'weekly' THEN datetime('now', '+7 days')
                ELSE datetime('now', '+1 day')
            END
        WHERE id = ?
    """, (hits, schedule_id))
    conn.commit()
    conn.close()

    # Alert if hits found
    if hits > 0 and sched.get("alert_on_hit"):
        _send_alert(sched["name"], hits, matched)

    return {
        "schedule": sched["name"],
        "hits": hits,
        "matched_iocs": matched,
        "error": result.get("error")
    }

def run_all_due() -> List[Dict]:
    """Run all enabled schedules that are due."""
    init_hunt_tables()
    conn = get_db()
    rows = conn.execute("""
        SELECT id FROM hunt_schedules
        WHERE enabled = 1
        AND (next_run IS NULL OR next_run <= datetime('now'))
    """).fetchall()
    conn.close()

    results = []
    for row in rows:
        results.append(run_schedule(row["id"]))
    return results

def get_stats() -> Dict:
    """Get summary stats for dashboard."""
    init_hunt_tables()
    conn = get_db()
    total     = conn.execute("SELECT COUNT(*) FROM hunt_schedules").fetchone()[0]
    enabled   = conn.execute("SELECT COUNT(*) FROM hunt_schedules WHERE enabled=1").fetchone()[0]
    total_runs= conn.execute("SELECT COUNT(*) FROM hunt_results").fetchone()[0]
    total_hits= conn.execute("SELECT SUM(hits) FROM hunt_results").fetchone()[0] or 0
    recent    = conn.execute("""
        SELECT r.*, s.name as schedule_name
        FROM hunt_results r JOIN hunt_schedules s ON r.schedule_id = s.id
        WHERE r.hits > 0
        ORDER BY r.run_at DESC LIMIT 5
    """).fetchall()
    conn.close()
    return {
        "total_schedules": total,
        "enabled": enabled,
        "total_runs": total_runs,
        "total_hits": total_hits,
        "recent_hits": [dict(r) for r in recent]
    }
