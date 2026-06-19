"""
V Hunt Authentication Module
Simple session-based auth with SQLite user store.
"""
import sqlite3, hashlib, secrets, os
from functools import wraps
from flask import session, redirect, url_for, request, jsonify

DB_PATH = "/opt/vhunt/data/vhunt.db"

def get_db():
    import time as _t
    for _attempt in range(5):
        try:
            db = sqlite3.connect(DB_PATH, timeout=120)
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA busy_timeout=60000")
            db.execute("PRAGMA synchronous=NORMAL")
            db.row_factory = sqlite3.Row
            return db
        except sqlite3.OperationalError as _e:
            if "locked" in str(_e) and _attempt < 4:
                _t.sleep(1 * (_attempt + 1))
                continue
            raise

def init_auth_schema():
    db = get_db()
    db.execute("""
        CREATE TABLE IF NOT EXISTS auth_users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            salt TEXT NOT NULL,
            role TEXT DEFAULT 'analyst',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_login TIMESTAMP,
            active INTEGER DEFAULT 1
        )
    """)
    db.execute("""
        CREATE TABLE IF NOT EXISTS auth_sessions (
            token TEXT PRIMARY KEY,
            user_id INTEGER,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            expires_at TIMESTAMP,
            ip_address TEXT
        )
    """)
    db.commit()
    # Create default admin if no users exist
    count = db.execute("SELECT COUNT(*) FROM auth_users").fetchone()[0]
    if count == 0:
        import secrets as _secrets
        _default_pw = _secrets.token_urlsafe(12)
        create_user("admin", _default_pw, "admin")
        print("=" * 60)
        print("[Auth] First-run admin account created.")
        print(f"[Auth] Username: admin")
        print(f"[Auth] Password: {_default_pw}")
        print("[Auth] SAVE THIS PASSWORD NOW — it will not be shown again.")
        print("[Auth] Change it immediately after first login via /settings.")
        print("=" * 60)
    db.close()

def hash_password(password: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode(), salt.encode(), 310000
    ).hex()

def create_user(username: str, password: str, role: str = "analyst") -> bool:
    db = get_db()
    try:
        salt = secrets.token_hex(32)
        pw_hash = hash_password(password, salt)
        db.execute(
            "INSERT INTO auth_users (username, password_hash, salt, role) VALUES (?,?,?,?)",
            (username, pw_hash, salt, role)
        )
        db.commit()
        return True
    except sqlite3.IntegrityError:
        return False
    finally:
        db.close()

def verify_user(username: str, password: str):
    db = get_db()
    row = db.execute(
        "SELECT * FROM auth_users WHERE username=? AND active=1", (username,)
    ).fetchone()
    db.close()
    if not row:
        return None
    ph = hash_password(password, row["salt"])
    if secrets.compare_digest(ph, row["password_hash"]):
        return dict(row)
    return None

def login_user(user: dict, ip: str = "") -> str:
    token = secrets.token_urlsafe(48)
    db = get_db()
    try:
        db.execute("PRAGMA busy_timeout=60000")
        db.execute(
            "UPDATE auth_users SET last_login=CURRENT_TIMESTAMP WHERE id=?",
            (user["id"],)
        )
    except Exception as _le:
        pass  # Non-critical — login still succeeds
    db.execute(
        "INSERT INTO auth_sessions (token, user_id, ip_address, expires_at) VALUES (?,?,?, datetime('now','+8 hours'))",
        (token, user["id"], ip)
    )
    db.commit()
    db.close()
    return token

def logout_user(token: str):
    db = get_db()
    db.execute("DELETE FROM auth_sessions WHERE token=?", (token,))
    db.commit()
    db.close()

def get_current_user():
    token = session.get("token")
    if not token:
        return None
    db = get_db()
    row = db.execute("""
        SELECT u.* FROM auth_users u
        JOIN auth_sessions s ON s.user_id = u.id
        WHERE s.token=? AND s.expires_at > datetime('now') AND u.active=1
    """, (token,)).fetchone()
    db.close()
    return dict(row) if row else None

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        user = get_current_user()
        if not user:
            if request.is_json:
                return jsonify({"error": "Authentication required"}), 401
            return redirect(url_for("login_page"))
        return f(*args, **kwargs)
    return decorated

def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        user = get_current_user()
        if not user:
            return redirect(url_for("login_page"))
        if user.get("role") != "admin":
            return jsonify({"error": "Admin required"}), 403
        return f(*args, **kwargs)
    return decorated

def change_password(username: str, new_password: str) -> bool:
    db = get_db()
    salt = secrets.token_hex(32)
    pw_hash = hash_password(new_password, salt)
    db.execute(
        "UPDATE auth_users SET password_hash=?, salt=? WHERE username=?",
        (pw_hash, salt, username)
    )
    db.commit()
    db.close()
    return True

def list_users():
    db = get_db()
    rows = db.execute(
        "SELECT id, username, role, created_at, last_login, active FROM auth_users"
    ).fetchall()
    db.close()
    return [dict(r) for r in rows]
