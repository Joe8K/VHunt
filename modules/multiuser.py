"""
V Hunt — Multi-User System + Bulk IOC Import + Error Logging
"""
import sqlite3, json, hashlib, os, csv, io, re
from datetime import datetime, timezone

DB = "/opt/vhunt/data/vhunt.db"

def get_db():
    conn = sqlite3.connect(DB, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn

def _now(): return datetime.now(timezone.utc).isoformat()
def _hash_pw(pw): return hashlib.sha256(pw.encode()).hexdigest()

# ── User Management ────────────────────────────────────────────
def create_user(username, password, role="analyst", email="") -> dict:
    conn = get_db(); c = conn.cursor()
    try:
        c.execute("""INSERT INTO app_users (username,password_hash,role,email,created_at)
            VALUES (?,?,?,?,?)""", (username, _hash_pw(password), role, email, _now()))
        uid = c.lastrowid; conn.commit(); conn.close()
        return {"id": uid, "username": username, "role": role}
    except Exception as e:
        conn.close()
        return {"error": str(e)}

def get_users() -> list:
    conn = get_db(); c = conn.cursor()
    rows = [dict(r) for r in c.execute("SELECT id,username,role,email,active,created_at,last_login FROM app_users ORDER BY created_at DESC").fetchall()]
    conn.close()
    return rows

def update_user_role(user_id, role):
    conn = get_db(); c = conn.cursor()
    c.execute("UPDATE app_users SET role=? WHERE id=?", (role, user_id))
    conn.commit(); conn.close()

def deactivate_user(user_id):
    conn = get_db(); c = conn.cursor()
    c.execute("UPDATE app_users SET active=0 WHERE id=?", (user_id,))
    conn.commit(); conn.close()

# ── API Key Management ─────────────────────────────────────────
def generate_api_key(name, user_id=1, permissions=None) -> dict:
    import secrets
    raw_key  = f"vhunt_{secrets.token_urlsafe(32)}"
    key_hash = hashlib.sha256(raw_key.encode()).hexdigest()
    preview  = raw_key[:12] + "..." + raw_key[-4:]
    conn     = get_db(); c = conn.cursor()
    c.execute("""INSERT INTO app_api_keys (name,key_hash,key_preview,user_id,permissions,created_at)
        VALUES (?,?,?,?,?,?)""",
        (name, key_hash, preview, user_id, json.dumps(permissions or ["read"]), _now()))
    kid = c.lastrowid; conn.commit(); conn.close()
    return {"id": kid, "key": raw_key, "preview": preview, "name": name}

def get_api_keys() -> list:
    conn = get_db(); c = conn.cursor()
    rows = [dict(r) for r in c.execute("SELECT id,name,key_preview,user_id,permissions,active,last_used,created_at FROM app_api_keys ORDER BY created_at DESC").fetchall()]
    conn.close()
    return rows

def revoke_api_key(key_id):
    conn = get_db(); c = conn.cursor()
    c.execute("UPDATE app_api_keys SET active=0 WHERE id=?", (key_id,))
    conn.commit(); conn.close()

# ── Bulk IOC Import ────────────────────────────────────────────
def import_iocs_csv(csv_content: str, default_type="ip", default_confidence=70) -> dict:
    """Import IOCs from CSV. Columns: value, type, malware_family, confidence, source"""
    conn    = get_db(); c = conn.cursor()
    imported = failed = 0
    errors   = []

    reader = csv.DictReader(io.StringIO(csv_content))
    rows   = list(reader)
    if not rows:
        # Try simple list format (one IOC per line)
        lines  = [l.strip() for l in csv_content.splitlines() if l.strip()]
        rows   = [{"value": l, "type": default_type} for l in lines]

    for row in rows:
        value  = row.get("value","").strip() or row.get("ioc","").strip() or row.get("indicator","").strip()
        typ    = row.get("type","").strip() or default_type
        family = row.get("malware_family","").strip() or row.get("family","").strip()
        conf   = int(row.get("confidence",default_confidence) or default_confidence)
        source = row.get("source","bulk_import").strip()

        if not value:
            failed += 1
            continue
        try:
            c.execute("""INSERT OR IGNORE INTO iocs
                (value,type,malware_family,confidence,source,created_at)
                VALUES (?,?,?,?,?,?)""",
                (value, typ, family, conf, source, _now()))
            imported += c.rowcount
        except Exception as e:
            failed += 1
            errors.append(str(e))

    conn.commit(); conn.close()
    return {"imported": imported, "failed": failed, "total": len(rows), "errors": errors[:5]}

def import_iocs_stix(stix_json: str) -> dict:
    """Import IOCs from STIX 2.1 JSON bundle."""
    try:
        bundle = json.loads(stix_json)
        objects = bundle.get("objects", [])
        conn = get_db(); c = conn.cursor()
        imported = 0
        for obj in objects:
            if obj.get("type") == "indicator":
                pattern = obj.get("pattern","")
                # Parse STIX pattern: [domain-name:value = 'evil.com']
                matches = re.findall(r"\[([\w-]+):value = '([^']+)'\]", pattern)
                for stix_type, value in matches:
                    type_map = {"domain-name":"domain","ipv4-addr":"ip",
                                "url":"url","file":"hash","email-addr":"email"}
                    ioc_type = type_map.get(stix_type, "unknown")
                    c.execute("""INSERT OR IGNORE INTO iocs
                        (value,type,confidence,source,created_at)
                        VALUES (?,?,?,?,?)""",
                        (value, ioc_type, 75, "stix_import", _now()))
                    imported += c.rowcount
        conn.commit(); conn.close()
        return {"imported": imported, "total_objects": len(objects)}
    except Exception as e:
        return {"error": str(e)}

def apply_data_retention(days: int = 365) -> dict:
    """Remove IOCs older than N days with low confidence."""
    conn = get_db(); c = conn.cursor()
    c.execute("""DELETE FROM iocs WHERE
        created_at < datetime('now', ?) AND confidence < 50""", (f"-{days} days",))
    deleted = c.rowcount
    conn.commit(); conn.close()
    return {"deleted": deleted, "retention_days": days}

# ── Error Logging ──────────────────────────────────────────────
def log_error(level, module, message, traceback="", request_url="", user=""):
    try:
        conn = get_db(); c = conn.cursor()
        c.execute("""INSERT INTO app_error_log
            (level,module,message,traceback,request_url,user,created_at)
            VALUES (?,?,?,?,?,?,?)""",
            (level, module, message[:1000], traceback[:2000], request_url, user, _now()))
        conn.commit(); conn.close()
    except Exception: pass

def get_error_log(level=None, limit=100) -> list:
    conn = get_db(); c = conn.cursor()
    q = "SELECT * FROM app_error_log"
    p = []
    if level: q += " WHERE level=?"; p.append(level)
    q += " ORDER BY created_at DESC LIMIT ?"
    p.append(limit)
    rows = [dict(r) for r in c.execute(q, p).fetchall()]
    conn.close()
    return rows
