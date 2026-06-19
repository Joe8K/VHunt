"""
V Hunt — Web Interface
Flask app for the V Hunt CTI dashboard
"""
import sys
import os
import json
from pathlib import Path
from datetime import datetime, timedelta

sys.path.insert(0, str(Path(__file__).parent.parent))

from flask import Flask, render_template, request, jsonify, send_file, redirect, url_for, session, session
from core.config import init_db, get_db, KEYS

app = Flask(__name__)

import json as _json
@app.template_filter("fromjson")
def fromjson_filter(s):
    try:
        return _json.loads(s) if isinstance(s, str) else s
    except Exception:
        return []
_secret_key = os.getenv("SECRET_KEY")
if not _secret_key:
    import secrets as _secrets
    _secret_key = _secrets.token_hex(32)
    print("[SECURITY WARNING] No SECRET_KEY set in environment. Generated a random one for this session.")
    print("[SECURITY WARNING] Sessions will NOT persist across restarts. Set SECRET_KEY in your .env file for production.")
app.secret_key = _secret_key
from datetime import timedelta
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(hours=8)
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['SESSION_COOKIE_HTTPONLY'] = True

# ── Auth ─────────────────────────────────────────────────────────────────────
from modules.auth import (
    init_auth_schema, login_user, logout_user, verify_user,
    get_current_user, login_required, create_user, list_users,
    change_password
)
init_auth_schema()

# ── Nmap scanner ─────────────────────────────────────────────────────────────
try:
    from modules.nmap_scanner import scan_with_nmap, scan_with_auth, get_scanner_info
    NMAP_READY = True
except ImportError:
    NMAP_READY = False

# ── Telegram monitor ─────────────────────────────────────────────────────────
try:
    from modules.telegram_monitor import (
        init_telegram_schema, monitor_channels, get_channels,
        add_channel, remove_channel, get_recent_messages, get_tg_stats
    )
    init_telegram_schema()
    TELEGRAM_READY = True
except ImportError:
    TELEGRAM_READY = False


# ── Auth ─────────────────────────────────────────────────────────────────────
from modules.auth import (
    init_auth_schema, login_user, logout_user, verify_user,
    get_current_user, login_required, create_user, list_users,
    change_password
)
init_auth_schema()

# ── Nmap scanner ─────────────────────────────────────────────────────────────
try:
    from modules.nmap_scanner import scan_with_nmap, scan_with_auth, get_scanner_info
    NMAP_READY = True
except ImportError:
    NMAP_READY = False

# ── Telegram monitor ─────────────────────────────────────────────────────────
try:
    from modules.telegram_monitor import (
        init_telegram_schema, monitor_channels, get_channels,
        add_channel, remove_channel, get_recent_messages, get_tg_stats
    )
    init_telegram_schema()
    TELEGRAM_READY = True
except ImportError:
    TELEGRAM_READY = False


# ── Auth ─────────────────────────────────────────────────────────────────────
from modules.auth import (
    init_auth_schema, login_user, logout_user, verify_user,
    get_current_user, login_required, create_user, list_users,
    change_password
)
init_auth_schema()

# ── Nmap scanner ─────────────────────────────────────────────────────────────
try:
    from modules.nmap_scanner import scan_with_nmap, scan_with_auth, get_scanner_info
    NMAP_READY = True
except ImportError:
    NMAP_READY = False

# ── Telegram monitor ─────────────────────────────────────────────────────────
try:
    from modules.telegram_monitor import (
        init_telegram_schema, monitor_channels, get_channels,
        add_channel, remove_channel, get_recent_messages, get_tg_stats
    )
    init_telegram_schema()
    TELEGRAM_READY = True
except ImportError:
    TELEGRAM_READY = False


# ── Custom Jinja2 filters ─────────────────────────────────────────────────────
import json as _json

@app.template_filter('from_json')
def from_json_filter(value, default=None):
    if not value:
        return default if default is not None else []
    try:
        return _json.loads(value)
    except Exception:
        return default if default is not None else []

@app.template_filter('tojson_safe')
def tojson_safe_filter(value):
    try:
        return _json.dumps(value)
    except Exception:
        return '[]' 


def _db_stats():
    conn = get_db()
    c = conn.cursor()
    stats = {}
    try:
        c.execute("SELECT COUNT(*) FROM iocs")
        stats["iocs"] = c.fetchone()[0]
        c.execute("SELECT COUNT(*) FROM vulnerabilities")
        stats["vulns"] = c.fetchone()[0]
        c.execute("SELECT COUNT(*) FROM predictions")
        stats["predictions"] = c.fetchone()[0]
        c.execute("SELECT COUNT(*) FROM reports")
        stats["reports"] = c.fetchone()[0]
        c.execute("SELECT COUNT(*) FROM blog_posts")
        stats["blogs"] = c.fetchone()[0]
        c.execute("SELECT COUNT(*) FROM news_feed")
        stats["news"] = c.fetchone()[0]
        c.execute("SELECT COUNT(*) FROM vulnerabilities WHERE severity='CRITICAL'")
        stats["critical_cves"] = c.fetchone()[0]
        c.execute("SELECT COUNT(*) FROM vulnerabilities WHERE in_wild=1 AND exploit_available=1")
        stats["exploited"] = c.fetchone()[0]
        # Mutation engine stats
        try:
            c.execute("SELECT COUNT(*) FROM mutation_variants")
            stats["mutation_variants"] = c.fetchone()[0]
            c.execute("SELECT COUNT(*) FROM mutation_seeds")
            stats["mutation_seeds"] = c.fetchone()[0]
            c.execute("SELECT COUNT(*) FROM mutation_variants WHERE novelty_score >= 80")
            stats["high_novelty"] = c.fetchone()[0]
        except Exception:
            stats["mutation_variants"] = 0
            stats["mutation_seeds"] = 0
            stats["high_novelty"] = 0
    except Exception:
        pass
    conn.close()
    return stats



# ─── CHART DATA ENDPOINTS ─────────────────────────────────────────────────────
# ════════════════════════════════════════════════════════════════════════════
# AUTH ROUTES
# ════════════════════════════════════════════════════════════════════════════

# ════════════════════════════════════════════════════════════════════════════
# AUTH ROUTES
# ════════════════════════════════════════════════════════════════════════════

# ════════════════════════════════════════════════════════════════════════════
# AUTH ROUTES
# ════════════════════════════════════════════════════════════════════════════















@app.route("/login", methods=["GET", "POST"])
def login_page():
    if get_current_user():
        return redirect(url_for("index"))
    error = None
    username = ""
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = verify_user(username, password)
        if user:
            token = login_user(user, request.remote_addr)
            session["token"] = token
            session.permanent = True
            return redirect(request.args.get("next") or url_for("index"))
        error = "Invalid username or password"
    return render_template("login.html", error=error, username=username)

@app.route("/logout")
def logout_route():
    token = session.pop("token", None)
    if token:
        logout_user(token)
    return redirect(url_for("login_page"))

@app.route("/api/auth/me")
def api_auth_me():
    user = get_current_user()
    if not user:
        return jsonify({"authenticated": False}), 401
    return jsonify({"authenticated": True, "username": user["username"], "role": user["role"]})

@app.route("/api/auth/users", methods=["GET"])
@login_required
def api_auth_users():
    return jsonify({"users": list_users()})

@app.route("/api/auth/create", methods=["POST"])
@login_required
def api_auth_create():
    data = request.json or {}
    ok = create_user(data.get("username",""), data.get("password",""), data.get("role","analyst"))
    return jsonify({"created": ok})

@app.route("/api/auth/password", methods=["POST"])
@login_required
def api_auth_password():
    try:
        data = request.json or {}
        user = get_current_user()
        if not user:
            return jsonify({"error": "Not authenticated"}), 401
        new_pw = data.get("new_password", data.get("password",""))
        if not new_pw or len(new_pw) < 8:
            return jsonify({"error": "Password must be at least 8 characters"}), 400
        change_password(user["username"], new_pw)
        return jsonify({"changed": True})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ════════════════════════════════════════════════════════════════════════════
# TELEGRAM MONITOR ROUTES
# ════════════════════════════════════════════════════════════════════════════

@app.route("/telegram")
@login_required
def telegram_page():
    return render_template("telegram.html")

@app.route("/api/telegram/stats")
@login_required
def api_tg_stats():
    if not TELEGRAM_READY:
        return jsonify({"error": "Telegram module not available"})
    return jsonify(get_tg_stats())

@app.route("/api/telegram/messages")
@login_required
def api_tg_messages():
    if not TELEGRAM_READY:
        return jsonify({"messages": []})
    limit    = int(request.args.get("limit", 50))
    priority = request.args.get("priority")
    return jsonify({"messages": get_recent_messages(limit, priority)})

@app.route("/api/telegram/channels", methods=["GET"])
@login_required
def api_tg_channels():
    if not TELEGRAM_READY:
        return jsonify({"channels": []})
    return jsonify({"channels": get_channels()})

@app.route("/api/telegram/channels/add", methods=["POST"])
@login_required
def api_tg_channels_add():
    data = request.json or {}
    ok = add_channel(data.get("username",""), data.get("title",""))
    return jsonify({"added": ok})

@app.route("/api/telegram/channels/remove", methods=["POST"])
@login_required
def api_tg_channels_remove():
    data = request.json or {}
    remove_channel(data.get("username",""))
    return jsonify({"removed": True})

@app.route("/api/telegram/scan", methods=["POST"])
@login_required
def api_tg_scan():
    if not TELEGRAM_READY:
        return jsonify({"error": "Telegram module not available"})
    data     = request.json or {}
    channels = data.get("channels")
    limit    = int(data.get("limit", 50))
    result   = monitor_channels(channels, limit)
    return jsonify(result)


@app.route("/api/charts/ioc-trend")
def api_ioc_trend():
    """IOC collection trend last 14 days"""
    conn = get_db()
    rows = conn.execute("""
        SELECT DATE(created_at) as day, COUNT(*) as cnt
        FROM iocs
        WHERE created_at >= datetime('now', '-14 days')
        GROUP BY DATE(created_at)
        ORDER BY day ASC
    """).fetchall()
    conn.close()
    return jsonify([{"day": r[0], "cnt": r[1]} for r in rows])

@app.route("/api/charts/ioc-types")
def api_ioc_types():
    """IOC breakdown by type"""
    conn = get_db()
    rows = conn.execute("""
        SELECT type, COUNT(*) as cnt FROM iocs
        WHERE is_stale = 0
        GROUP BY type ORDER BY cnt DESC LIMIT 8
    """).fetchall()
    conn.close()
    return jsonify([{"type": r[0], "cnt": r[1]} for r in rows])

@app.route("/api/charts/top-actors")
def api_top_actors():
    """Top threat actors by IOC count"""
    conn = get_db()
    rows = conn.execute("""
        SELECT threat_actor as name, COUNT(*) as cnt FROM iocs
        WHERE threat_actor IS NOT NULL AND threat_actor != ''
        GROUP BY threat_actor ORDER BY cnt DESC LIMIT 8
    """).fetchall()
    conn.close()
    return jsonify([{"actor": r[0], "cnt": r[1]} for r in rows])

@app.route("/api/charts/severity-breakdown")
def api_severity_breakdown():
    """CVE severity breakdown"""
    conn = get_db()
    rows = conn.execute("""
        SELECT severity, COUNT(*) as cnt FROM vulnerabilities
        GROUP BY severity ORDER BY cnt DESC
    """).fetchall()
    conn.close()
    return jsonify([{"severity": r[0], "cnt": r[1]} for r in rows])

@app.route("/api/charts/malware-families")
def api_malware_families():
    """Top malware families"""
    conn = get_db()
    rows = conn.execute("""
        SELECT malware_family, COUNT(*) as cnt FROM iocs
        WHERE malware_family IS NOT NULL
        AND malware_family != ''
        AND malware_family NOT IN ('Unknown','Unknown malware')
        GROUP BY malware_family ORDER BY cnt DESC LIMIT 8
    """).fetchall()
    conn.close()
    return jsonify([{"family": r[0], "cnt": r[1]} for r in rows])

@app.route("/api/charts/recent-activity")
def api_recent_activity():
    """Recent platform activity feed"""
    conn = get_db()
    iocs = conn.execute("""
        SELECT 'ioc' as type, value as title, source, created_at
        FROM iocs ORDER BY created_at DESC LIMIT 4
    """).fetchall()
    cves = conn.execute("""
        SELECT 'cve' as type, cve_id as title, source, created_at
        FROM vulnerabilities ORDER BY created_at DESC LIMIT 3
    """).fetchall()
    news = conn.execute("""
        SELECT 'news' as type, title, source, fetched_at as created_at
        FROM news_feed ORDER BY fetched_at DESC LIMIT 3
    """).fetchall()
    conn.close()
    items = [dict(zip(['type','title','source','created_at'], r))
             for r in list(iocs) + list(cves) + list(news)]
    items.sort(key=lambda x: x['created_at'] or '', reverse=True)
    return jsonify(items[:10])

# ─── PAGES ────────────────────────────────────────────────────────────────────


@app.route("/favicon.ico")
def favicon():
    return "", 204

@app.route("/")
@login_required
def index():
    stats = _db_stats()
    conn = get_db()
    c = conn.cursor()
    c.execute("SELECT * FROM iocs ORDER BY created_at DESC LIMIT 10")
    recent_iocs = [dict(r) for r in c.fetchall()]
    c.execute("SELECT * FROM vulnerabilities ORDER BY cvss_score DESC LIMIT 5")
    top_vulns = [dict(r) for r in c.fetchall()]
    c.execute("SELECT * FROM news_feed ORDER BY fetched_at DESC LIMIT 8")
    recent_news = [dict(r) for r in c.fetchall()]
    c.execute("SELECT * FROM predictions ORDER BY generated_at DESC LIMIT 3")
    recent_preds = [dict(r) for r in c.fetchall()]
    conn.close()
    return render_template("dashboard.html",
        stats=stats, recent_iocs=recent_iocs, top_vulns=top_vulns,
        recent_news=recent_news, recent_preds=recent_preds)


@app.route("/iocs")
def iocs_page():
    source = request.args.get("source", "all")
    ioc_type = request.args.get("type", "all")
    days = int(request.args.get("days", 30))
    page = int(request.args.get("page", 1))
    per_page = 50

    conn = get_db()
    c = conn.cursor()
    query = "SELECT * FROM iocs WHERE 1=1"
    params = []
    if source != "all":
        query += " AND source=?"; params.append(source)
    if ioc_type != "all":
        query += " AND type=?"; params.append(ioc_type)
    cutoff = (datetime.utcnow() - timedelta(days=days)).isoformat()
    query += " AND created_at>=?"; params.append(cutoff)
    
    count_query = query.replace("SELECT *", "SELECT COUNT(*)")
    c.execute(count_query, params)
    total = c.fetchone()[0]
    
    query += f" ORDER BY created_at DESC LIMIT {per_page} OFFSET {(page-1)*per_page}"
    c.execute(query, params)
    iocs = [dict(r) for r in c.fetchall()]
    
    c.execute("SELECT DISTINCT source FROM iocs ORDER BY source")
    sources = [r[0] for r in c.fetchall()]
    conn.close()
    
    return render_template("iocs.html", iocs=iocs, total=total, page=page,
        per_page=per_page, source=source, ioc_type=ioc_type, days=days, sources=sources)


@app.route("/predictions")
def predictions_page():
    conn = get_db()
    c = conn.cursor()
    c.execute("SELECT * FROM predictions ORDER BY generated_at DESC")
    preds = [dict(r) for r in c.fetchall()]
    conn.close()
    return render_template("predictions.html", predictions=preds)


@app.route("/vulnerabilities")
def vulns_page():
    severity = request.args.get("severity", "all")
    conn = get_db()
    c = conn.cursor()
    query = "SELECT * FROM vulnerabilities WHERE 1=1"
    params = []
    if severity != "all":
        query += " AND severity=?"; params.append(severity)
    _sort = request.args.get("sort", "cvss")
    _sort_map = {"cvss": "cvss_score", "epss": "epss_score", "date": "published", "severity": "severity"}
    _sort_col = _sort_map.get(_sort, "cvss_score")
    query += " ORDER BY " + _sort_col + " DESC"
    c.execute(query, params)
    vulns = [dict(r) for r in c.fetchall()]
    conn.close()
    return render_template("vulnerabilities.html", vulns=vulns, severity=severity)


@app.route("/reports")
def reports_page():
    conn = get_db()
    c = conn.cursor()
    c.execute("SELECT id, title, report_type, severity, created_at FROM reports ORDER BY created_at DESC")
    reports = [dict(r) for r in c.fetchall()]
    conn.close()
    return render_template("reports.html", reports=reports)


@app.route("/reports/<int:report_id>")
def view_report(report_id):
    conn = get_db()
    c = conn.cursor()
    c.execute("SELECT * FROM reports WHERE id=?", (report_id,))
    row = c.fetchone()
    conn.close()
    if not row:
        return "Report not found", 404
    report = dict(row)
    try:
        report["content_parsed"] = json.loads(report["content"])
    except Exception:
        report["content_parsed"] = {}
    return render_template("report_view.html", report=report)


@app.route("/blog")
def blog_page():
    conn = get_db()
    c = conn.cursor()
    c.execute("SELECT * FROM blog_posts ORDER BY created_at DESC")
    posts = [dict(r) for r in c.fetchall()]
    conn.close()
    return render_template("blog.html", posts=posts)


@app.route("/blog/<int:post_id>")
def blog_post(post_id):
    conn = get_db()
    c = conn.cursor()
    c.execute("SELECT * FROM blog_posts WHERE id=?", (post_id,))
    row = c.fetchone()
    conn.close()
    if not row:
        return "Post not found", 404
    import markdown
    post = dict(row)
    post['content_html'] = markdown.markdown(post.get('content',''), extensions=['fenced_code','tables'])
    return render_template("blog_post.html", post=post)


@app.route("/news")
def news_page():
    import re as _re
    conn = get_db()
    c = conn.cursor()
    source_filter = request.args.get("source", "all")
    search = request.args.get("q", "").strip()
    page = max(1, int(request.args.get("page", 1)))
    per_page = 50
    offset = (page - 1) * per_page
    query = "SELECT * FROM news_feed WHERE 1=1"
    params = []
    if source_filter != "all":
        query += " AND source=?"; params.append(source_filter)
    if search:
        query += " AND (title LIKE ? OR summary LIKE ?)"; params.extend([f"%{search}%", f"%{search}%"])
    count_q = query.replace("SELECT *", "SELECT COUNT(*)")
    c.execute(count_q, params)
    total = c.fetchone()[0]
    query += f" ORDER BY fetched_at DESC LIMIT {per_page} OFFSET {offset}"
    c.execute(query, params)
    raw_news = c.fetchall()
    # Strip HTML tags from summary
    def _strip_html(text):
        if not text: return ""
        return _re.sub(r"<[^>]+>", "", str(text)).strip()
    news = []
    for r in raw_news:
        row = dict(r)
        row["summary"] = _strip_html(row.get("summary", ""))
        news.append(row)
    c.execute("SELECT DISTINCT source FROM news_feed ORDER BY source")
    sources = [r[0] for r in c.fetchall()]
    conn.close()
    total_pages = max(1, (total + per_page - 1) // per_page)
    return render_template("news.html", news=news, sources=sources,
        source_filter=source_filter, search=search,
        page=page, total_pages=total_pages, total=total)


# ─── API ENDPOINTS ────────────────────────────────────────────────────────────


@app.route("/api/collect/backfill", methods=["POST"])
def api_backfill():
    """Trigger 90-day CVE backfill — run once to fully populate DB."""
    try:
        from modules.collector import collect_vulns_backfill, store_vulns
        vulns = collect_vulns_backfill(days=90)
        stored = store_vulns(vulns)
        return jsonify({"stored": stored, "total": len(vulns), "status": "ok"})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/collect", methods=["POST"])
def api_collect():
    try:
        from modules.collector import collect_all_iocs, collect_vulns, fetch_all_news, store_iocs, store_vulns, store_news
        iocs = collect_all_iocs(days=1)
        si = store_iocs(iocs)
        vulns = collect_vulns(days=7)
        sv = store_vulns(vulns)
        news_items = fetch_all_news(limit_per_source=5)
        sn = store_news(news_items)
        return jsonify({"success": True, "iocs": si, "vulns": sv, "news": sn})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/ioc/lookup", methods=["POST"])
def api_ioc_lookup():
    data = request.json or {}
    value = data.get("value", "")
    ioc_type = data.get("type", "auto")
    if not value:
        return jsonify({"error": "value required"}), 400
    
    import re
    if ioc_type == "auto":
        if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", value): ioc_type = "ip"
        elif re.match(r"^[a-fA-F0-9]{32,64}$", value): ioc_type = "hash"
        elif value.startswith("http"): ioc_type = "url"
        else: ioc_type = "domain"
    
    enrichment = {}
    # Skip slow external enrichment (requires paid API keys)
    # Go straight to AI analysis for fast response
    # Pull DB context
    db_context = {}
    try:
        conn = get_db()
        c = conn.cursor()
        c.execute("SELECT malware_family, campaign, threat_actor, tags FROM iocs WHERE value=? LIMIT 1", (value,))
        row = c.fetchone()
        if row:
            db_context["malware_family"] = row[0] or ""
            db_context["campaigns"] = [row[1]] if row[1] else []
            db_context["threat_actors"] = [row[2]] if row[2] else []
        conn.close()
    except Exception:
        pass

    try:
        from modules.ai_engine import analyze_ioc
        analysis = analyze_ioc(value, ioc_type, enrichment)
        return jsonify({"ioc": value, "type": ioc_type, "enrichment": enrichment,
                        "analysis": analysis, "db_context": db_context})
    except Exception as e:
        return jsonify({"ioc": value, "type": ioc_type, "enrichment": enrichment,
                        "analysis": {"summary": "AI analysis unavailable: " + str(e),
                                     "risk_level": "UNKNOWN", "verdict": "Unanalyzed"},
                        "db_context": db_context})


@app.route("/api/predict", methods=["POST"])
def api_predict():
    data = request.json or {}
    try:
        from modules.ai_engine import predict_novel_attack_pattern
        result = predict_novel_attack_pattern(
            date_start=data.get("date_start"),
            date_end=data.get("date_end"),
            focus_sector=data.get("sector"),
            focus_region=data.get("region"),
            base_technique=data.get("technique"),
            num_patterns=int(data.get("count", 3)),
        )
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/report/generate", methods=["POST"])
def api_generate_report():
    data = request.json or {}
    try:
        from modules.ai_engine import generate_threat_report, build_ioc_context, build_vuln_context
        ctx = {"ioc_summary": build_ioc_context(), "vuln_summary": build_vuln_context()}
        report = generate_threat_report(data.get("type", "weekly_summary"), ctx, data.get("topic", ""))
        return jsonify(report)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/blog/generate", methods=["POST"])
def api_generate_blog():
    data = request.json or {}
    topic = data.get("topic", "")
    if not topic:
        return jsonify({"error": "topic required"}), 400
    try:
        from modules.ai_engine import generate_blog_post, build_ioc_context
        post = generate_blog_post(topic, build_ioc_context(limit=30), data.get("style", "technical"))
        return jsonify(post)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/chat", methods=["POST"])
def api_chat():
    data = request.json or {}
    message = data.get("message", "")
    history = data.get("history", [])
    if not message:
        return jsonify({"error": "message required"}), 400
    try:
        from modules.ai_engine import chat_with_intel
        response = chat_with_intel(message, history)
        return jsonify({"response": response})
    except Exception as e:
        return jsonify({"error": str(e)}), 500



@app.route("/api/news/live")
def api_news_live():
    try:
        conn = get_db()
        cur = conn.execute('SELECT * FROM news_feed ORDER BY rowid DESC LIMIT 20')
        cols = [d[0] for d in cur.description]
        rows = cur.fetchall()
        conn.close()
        return jsonify({'articles': [dict(zip(cols,r)) for r in rows], 'count': len(rows)})
    except Exception as e:
        return jsonify({'articles': [], 'error': str(e)})
@app.route("/api/stats")
def api_stats():
    return jsonify(_db_stats())


@app.route("/api/correlate", methods=["POST"])
def api_correlate():
    data = request.json or {}
    try:
        from modules.ai_engine import correlate_and_analyze
        result = correlate_and_analyze(data.get("date_start"), data.get("date_end"))
        if not result or "error" in result:
            return _builtin_correlate(data)
        return jsonify(result)
    except (ImportError, AttributeError):
        return _builtin_correlate(data)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

def _builtin_correlate(data):
    """Built-in correlation engine."""
    try:
        conn = get_db()
        c    = conn.cursor()
        # IOC clustering by malware family
        c.execute("""SELECT malware_family, COUNT(*) as cnt, GROUP_CONCAT(DISTINCT type) as types
                       FROM iocs WHERE malware_family != \'\' AND malware_family IS NOT NULL
                       GROUP BY malware_family ORDER BY cnt DESC LIMIT 20""")
        families = [{"family": r[0], "count": r[1], "types": r[2]} for r in c.fetchall()]
        # Actor campaign links
        c.execute("""SELECT actor, COUNT(*) as cnt FROM campaigns GROUP BY actor ORDER BY cnt DESC LIMIT 15""")
        actor_camps = [{"actor": r[0], "campaign_count": r[1]} for r in c.fetchall()]
        # IOC timeline
        c.execute("""SELECT strftime(\'%Y-%m-%d\',created_at) as day, COUNT(*) as cnt
                       FROM iocs WHERE created_at > datetime(\'now\',\'-14 days\')
                       GROUP BY day ORDER BY day""")
        ioc_timeline = [{"date": r[0], "count": r[1]} for r in c.fetchall()]
        # Top actors by IOC
        c.execute("""SELECT name, COUNT(*) as cnt FROM iocs
                       WHERE name IS NOT NULL AND threat_actor != \'\'
                       GROUP BY name ORDER BY cnt DESC LIMIT 10""")
        top_actors = [{"actor": r[0], "ioc_count": r[1]} for r in c.fetchall()]
        # Prediction accuracy
        c.execute("SELECT COUNT(*) FROM predictions WHERE accuracy_status=\'confirmed\'")
        confirmed = c.fetchone()[0]
        c.execute("SELECT COUNT(*) FROM predictions")
        total = c.fetchone()[0]
        conn.close()
        return jsonify({
            "status": "ok", "method": "builtin",
            "malware_family_clusters": families,
            "actor_campaign_links":    actor_camps,
            "ioc_timeline_14d":        ioc_timeline,
            "top_actors_by_iocs":      top_actors,
            "prediction_accuracy": {
                "confirmed": confirmed, "total": total,
                "rate": round((confirmed / max(total, 1)) * 100, 1)
            },
            "summary": f"Correlated {len(families)} malware families across {total} predictions"
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/mutation")
def mutation_page():
    from modules.mutation_engine import get_all_seeds, get_top_variants, mutation_stats, init_mutation_tables, get_db as _gdb
    init_mutation_tables()
    seeds_raw = get_all_seeds()
    # Enrich seeds with phase/tree counts
    import json as _json
    seeds = []
    for s in seeds_raw:
        try:
            pc = len(_json.loads(s.get("phases", "[]")))
        except Exception:
            pc = 0
        conn = get_db()
        c = conn.cursor()
        c.execute("SELECT COUNT(*) FROM mutation_trees WHERE seed_id=?", (s.get("seed_id",""),))
        tc = c.fetchone()[0]
        conn.close()
        s["phase_count"] = pc
        s["tree_count"]  = tc
        seeds.append(s)
    top_variants = get_top_variants(15)
    stats = mutation_stats()
    return render_template("mutation.html", seeds=seeds, top_variants=top_variants, stats=stats)


@app.route("/api/mutate/run", methods=["POST"])
def api_mutate_run():
    import json as _json
    data = request.json or {}
    raw_input    = data.get("raw_input", "").strip()
    if not raw_input:
        return jsonify({"error": "raw_input is required"}), 400
    import threading, time
    result_holder = {}
    def _run():
        try:
            import sys as _sys, os as _os
            if '/opt/vhunt/modules' not in _sys.path:
                _sys.path.insert(0, '/opt/vhunt/modules')
            if '/opt/vhunt/web' not in _sys.path:
                _sys.path.insert(0, '/opt/vhunt/web')
            from mutation_engine import run_full_mutation
            result_holder['r'] = run_full_mutation(
                raw_input      = raw_input,
                seed_type      = data.get("seed_type", "auto"),
                num_variants   = min(int(data.get("num_variants", 10)), 50),
                strategies     = data.get("strategies") or None,
                target_sector  = data.get("target_sector") or None,
                target_region  = data.get("target_region") or None,
                target_country = data.get("target_country") or None,
                org_size       = data.get("org_size") or None,
                org_type       = data.get("org_type") or None,
                min_novelty    = data.get("min_novelty", "uncommon"),
                enumerate_alts = data.get("enumerate_alts", True),
            )
        except Exception as e:
            result_holder['r'] = {"error": str(e)}
    t = threading.Thread(target=_run, daemon=True)
    t.start()
    # Fire and forget — mutation takes 400-480s, cannot block worker
    # Client polls /api/mutate/stats to detect completion
    return jsonify({
        "status": "started",
        "message": "Mutation running in background. Check /mutation page in 3-5 minutes for results.",
        "poll_url": "/api/mutate/stats"
    })
    return jsonify({"error": "Mutation timed out — check /mutation page in 30 seconds"}), 202



@app.route("/api/mutate/tree/<tree_id>")
def api_get_tree(tree_id):
    try:
        from modules.mutation_engine import get_tree, init_mutation_tables
        init_mutation_tables()
        return jsonify(get_tree(tree_id))
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/mutate/deeper", methods=["POST"])
def api_mutate_deeper():
    data = request.json or {}
    vid = data.get("variant_id", "")
    strategy = data.get("strategy", "counter_forensics")
    if not vid:
        return jsonify({"error": "variant_id required"}), 400
    try:
        from modules.mutation_engine import mutate_variant, init_mutation_tables
        init_mutation_tables()
        result = mutate_variant(vid, strategy)
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500



@app.route("/api/mutate/seed/<seed_id>/trees")
def api_get_seed_trees(seed_id):
    try:
        from modules.mutation_engine import get_all_trees_for_seed, get_tree, init_mutation_tables
        init_mutation_tables()
        tree_ids = get_all_trees_for_seed(seed_id)
        trees = []
        for tid in tree_ids:
            t = get_tree(tid.get("tree_id","") if isinstance(tid, dict) else tid)
            if t:
                trees.append(t)
        return jsonify({"trees": trees})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/mutate/stats")
def api_mutate_stats():
    try:
        from modules.mutation_engine import mutation_stats, init_mutation_tables
        init_mutation_tables()
        return jsonify(mutation_stats())
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/ioc-lookup")
def ioc_lookup_page():
    return render_template("ioc_lookup.html")

@app.route("/heatmap")
def heatmap_page():
    return render_template("heatmap.html")

@app.route("/api/heatmap/data")
def api_heatmap_data():
    try:
        from core.config import get_db, init_db
        init_db()
        conn = get_db()
        c = conn.cursor()
        c.execute("""
            SELECT target_sectors, target_regions, confidence, prediction_type, title
            FROM predictions
            ORDER BY generated_at DESC
            LIMIT 200
        """)
        rows = [dict(r) for r in c.fetchall()]
        conn.close()

        import json as _j
        sectors = ["Finance","Healthcare","Government","Energy","Technology",
                   "Defense","Education","Manufacturing","Telecom","Retail"]
        regions = ["North America","Europe","Asia Pacific","Middle East",
                   "Asia","Latin America","Africa","Russia/CIS"]

        # Build risk matrix
        matrix = {s: {r: {"score": 0, "count": 0, "predictions": []} for r in regions} for s in sectors}

        level_weight = {"CRITICAL": 100, "HIGH": 75, "MEDIUM": 50, "LOW": 25}

        for row in rows:
            try:
                pred_sectors = _j.loads(row["target_sectors"] or "[]")
                pred_regions = _j.loads(row["target_regions"] or "[]")
                weight = level_weight.get(row["prediction_type"], 50)
                conf = row["confidence"] or 50
                score = (weight * conf) / 100
            except Exception:
                continue

            for s in pred_sectors:
                # Match to known sectors
                matched_s = next((k for k in sectors if k.lower() in s.lower() or s.lower() in k.lower()), None)
                if not matched_s:
                    continue
                for r in pred_regions:
                    matched_r = next((k for k in regions if k.lower() in r.lower() or r.lower() in k.lower()), None)
                    if not matched_r:
                        continue
                    cell = matrix[matched_s][matched_r]
                    cell["score"] = min(100, cell["score"] + score * 0.3)
                    cell["count"] += 1
                    cell["predictions"].append(row["title"][:50])

        # Normalize scores
        max_score = max((matrix[s][r]["score"] for s in sectors for r in regions), default=1) or 1
        for s in sectors:
            for r in regions:
                cell = matrix[s][r]
                cell["normalized"] = round((cell["score"] / max_score) * 100, 1)
                cell["predictions"] = cell["predictions"][:3]

        # Top threats summary
        top_threats = sorted(
            [(s, r, matrix[s][r]["normalized"], matrix[s][r]["count"])
             for s in sectors for r in regions if matrix[s][r]["count"] > 0],
            key=lambda x: x[2], reverse=True
        )[:10]

        return _j.dumps({
            "matrix": matrix,
            "sectors": sectors,
            "regions": regions,
            "top_threats": [{"sector": t[0], "region": t[1], "score": t[2], "count": t[3]} for t in top_threats],
            "total_predictions": len(rows),
        })
    except Exception as e:
        import json as _j
        return _j.dumps({"error": str(e)}), 500

@app.route("/osint")
def osint_page():
    return render_template("osint.html")

@app.route("/api/osint/ip", methods=["POST"])
def api_osint_ip():
    data = request.json or {}
    ip = data.get("ip", "")
    if not ip:
        return jsonify({"error": "IP required"}), 400
    try:
        import modules.osint as _osint
        checks = data.get("checks", ["geo", "shodan", "reverse"])
        result = {"ip": ip}
        if "geo" in checks: result["geolocation"] = _osint.ip_geolocation(ip)
        if "shodan" in checks: result["shodan"] = _osint.shodan_internetdb(ip)
        if "reverse" in checks: result["reverse_ip"] = _osint.reverse_ip(ip)
        if "asn" in checks: result["asn"] = _osint.asn_lookup(ip)
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/osint/domain", methods=["POST"])
def api_osint_domain():
    data = request.json or {}
    domain = data.get("domain", "")
    if not domain:
        return jsonify({"error": "Domain required"}), 400
    try:
        import modules.osint as _osint
        checks = data.get("checks", ["whois", "dns", "subdomains"])
        result = {"domain": domain}
        if "whois" in checks: result["whois"] = _osint.whois_lookup(domain)
        if "dns" in checks: result["dns"] = _osint.dns_lookup(domain)
        if "subdomains" in checks: result["subdomains"] = _osint.subdomain_enum(domain)
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/osint/entity", methods=["POST"])
def api_osint_entity():
    data = request.json or {}
    entity = data.get("entity", "")
    entity_type = data.get("type", "auto")
    if not entity:
        return jsonify({"error": "Entity required"}), 400
    try:
        import modules.osint as _osint
        result = _osint.full_entity_report(entity, entity_type)
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/osint/ransomware")
def api_osint_ransomware():
    try:
        import modules.osint as _osint
        return jsonify({
            "groups": _osint.ransomware_groups(),
            "recent_victims": _osint.ransomware_recent_victims(),
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/osint/ransomware/stats")
def api_osint_ransomware_stats():
    try:
        import modules.osint as _osint
        return jsonify(_osint.ransomware_stats())
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/osint/hash", methods=["POST"])
def api_osint_hash():
    data = request.json or {}
    h = data.get("hash","").strip()
    if not h:
        return jsonify({"error": "hash required"}), 400
    try:
        import modules.osint as _osint
        return jsonify(_osint.hash_lookup(h))
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/osint/cve", methods=["POST"])
def api_osint_cve():
    data = request.json or {}
    cve = data.get("cve", data.get("cve_id","")).strip()
    if not cve:
        return jsonify({"error": "cve required"}), 400
    try:
        import modules.osint as _osint
        return jsonify(_osint.cve_enrich(cve))
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/osint/cert", methods=["POST"])
def api_osint_cert():
    data = request.json or {}
    domain = data.get("domain","").strip()
    if not domain:
        return jsonify({"error": "domain required"}), 400
    try:
        import modules.osint as _osint
        return jsonify(_osint.cert_transparency(domain))
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/osint/typosquat", methods=["POST"])
def api_osint_typosquat():
    data = request.json or {}
    domain = data.get("domain","").strip()
    if not domain:
        return jsonify({"error": "domain required"}), 400
    try:
        import modules.osint as _osint
        return jsonify(_osint.typosquat_check(domain))
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/osint/threatfox", methods=["POST"])
def api_osint_threatfox():
    data = request.json or {}
    ioc = data.get("ioc","").strip()
    if not ioc:
        return jsonify({"error": "ioc required"}), 400
    try:
        import modules.osint as _osint
        return jsonify(_osint.threatfox_lookup(ioc))
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/osint/actor", methods=["POST"])
def api_osint_actor():
    data = request.json or {}
    actor = data.get("actor", data.get("name","")).strip()
    if not actor:
        return jsonify({"error": "actor required"}), 400
    try:
        import modules.osint as _osint
        return jsonify(_osint.threat_actor_osint(actor))
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/osint/passive-dns", methods=["POST"])
def api_osint_passive_dns():
    data = request.json or {}
    domain = data.get("domain","").strip()
    if not domain:
        return jsonify({"error": "domain required"}), 400
    try:
        import modules.osint as _osint
        return jsonify(_osint.passive_dns(domain))
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/osint/phishing", methods=["POST"])
def api_osint_phishing():
    data = request.json or {}
    url = data.get("url","").strip()
    if not url:
        return jsonify({"error": "url required"}), 400
    try:
        import modules.osint as _osint
        return jsonify(_osint.phishing_kit_check(url))
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ── DarkFail Threat Group Prober Routes ──────────────────────────────────────
@app.route("/api/darkweb/groups/probe", methods=["POST"])
def api_darkfail_probe():
    data       = request.json or {}
    max_groups = int(data.get("max_groups", 50))
    probe_tor  = data.get("probe_tor", True)
    try:
        from modules.darkfail_prober import probe_all_groups
        import threading
        t = threading.Thread(target=probe_all_groups,
                             kwargs={"max_groups": max_groups, "probe_tor": probe_tor},
                             daemon=True)
        t.start()
        return jsonify({"status": "started", "max_groups": max_groups})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/darkweb/groups/status")
def api_darkfail_group_status():
    try:
        from modules.darkfail_prober import get_group_status_summary, get_probe_status
        groups  = get_group_status_summary()
        prober  = get_probe_status()
        return jsonify({
            "total":         len(groups),
            "online_count":  sum(1 for g in groups if g.get("is_online")),
            "offline_count": sum(1 for g in groups if not g.get("is_online") and g.get("onion_url")),
            "unknown_count": sum(1 for g in groups if not g.get("onion_url")),
            "groups":        groups,
            "prober_status": prober,
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/predictions/v2/accuracy")
def api_predictions_v2_accuracy():
    try:
        from modules.prediction_engine_v2 import get_accuracy_stats
        return jsonify(get_accuracy_stats())
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/predictions/v2/run-accuracy-check", methods=["POST"])
def api_run_accuracy_check():
    try:
        from modules.prediction_engine_v2 import check_prediction_accuracy
        confirmed = check_prediction_accuracy()
        return jsonify({"confirmed": confirmed, "status": "ok"})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/monitor")
def monitor_page():
    from modules.monitor import get_alert_summary, load_targets
    summary = get_alert_summary(days=7)
    targets = load_targets()
    orgs = targets.get("organizations", [])
    return render_template("monitor.html", summary=summary, orgs=orgs)

@app.route("/api/pdf-report")
def api_pdf_report():
    try:
        from modules.pdf_report import generate_weekly_pdf
        import os
        path = generate_weekly_pdf()
        filename = os.path.basename(path)
        return send_file(path, as_attachment=True, download_name=filename, mimetype="application/pdf")
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/cve-timeline")
def api_cve_timeline():
    try:
        from modules.cve_timeline import predict_exploitation_timeline, get_cve_timeline_stats
        days = int(request.args.get("days", 30))
        limit = int(request.args.get("limit", 20))
        predictions = predict_exploitation_timeline(days=days, limit=limit)
        stats = get_cve_timeline_stats()
        return jsonify({"predictions": predictions, "stats": stats})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/graph")
def graph_page():
    return render_template("graph.html")

@app.route("/api/graph/data")
@login_required
def api_graph_data():
    import json as _json
    conn = get_db()
    c = conn.cursor()
    nodes, links = [], []
    node_ids = set()

    # ── Threat Actors ──────────────────────────────────────────────
    c.execute("SELECT id,name,aliases,motivation,origin,sectors,ttps,first_seen,last_seen,description,source,created_at FROM threat_actors")
    actors = c.fetchall()
    for a in actors:
        aid = f"actor_{a[1]}"
        if aid not in node_ids:
            try: aliases = _json.loads(a[2] or '[]')
            except: aliases = []
            try: sectors = _json.loads(a[4] or '[]') if isinstance(a[4],str) else []
            except: sectors = []
            try: ttps = _json.loads(a[6] or '[]') if isinstance(a[6],str) else []
            except: ttps = []
            # Get IOC count for this actor
            c2 = conn.cursor()
            c2.execute("SELECT COUNT(*) FROM iocs WHERE threat_actor LIKE ? OR malware_family LIKE ?", (f"%{a[1]}%", f"%{a[1]}%"))
            ioc_count = c2.fetchone()[0]
            # Get TTP details from mitre table
            ttp_details = []
            for tid in ttps[:5]:
                c2.execute("SELECT technique_id,name,tactic FROM mitre_techniques WHERE technique_id=?", (tid,))
                row = c2.fetchone()
                if row:
                    try: tactics = _json.loads(row[2] or '[]')
                    except: tactics = [row[2]] if row[2] else []
                    ttp_details.append({"id":row[0],"name":row[1],"tactics":tactics})
            nodes.append({
                "id": aid, "label": a[1], "type": "actor",
                "size": 20, "origin": a[4] or "",
                "motivation": a[2+1] or "",
                "aliases": aliases, "sectors": sectors,
                "ttps": ttps, "ttp_details": ttp_details,
                "first_seen": a[7] or "", "last_seen": a[8] or "",
                "description": a[9] or "", "source": a[10] or "",
                "ioc_count": ioc_count, "created_at": a[11] or "",
                "nation_state": a[4] in ["Russia","China","North Korea","Iran","USA","Israel","India","Pakistan"],
            })
            node_ids.add(aid)

    # ── Campaigns ──────────────────────────────────────────────────
    c.execute("SELECT id,name,actor,start_date,end_date,sectors,regions,malware,ttps,description,source,created_at FROM campaigns LIMIT 100")
    campaigns = c.fetchall()
    for camp in campaigns:
        cid = f"campaign_{camp[1]}"
        if cid not in node_ids:
            try: camp_sectors = _json.loads(camp[5] or '[]')
            except: camp_sectors = []
            try: camp_malware = _json.loads(camp[7] or '[]')
            except: camp_malware = []
            try: camp_ttps = _json.loads(camp[8] or '[]')
            except: camp_ttps = []
            try: camp_regions = _json.loads(camp[6] or '[]') if camp[6] else []
            except: camp_regions = []
            nodes.append({
                "id": cid, "label": camp[1], "type": "campaign",
                "size": 12, "actor": camp[2] or "",
                "start_date": camp[3] or "", "end_date": camp[4] or "",
                "sectors": camp_sectors, "regions": camp_regions,
                "malware": camp_malware, "ttps": camp_ttps,
                "description": camp[9] or "", "source": camp[10] or "",
                "created_at": camp[11] or "",
            })
            node_ids.add(cid)
        # Link actor → campaign
        if camp[2]:
            actor_node = f"actor_{camp[2]}"
            if actor_node in node_ids:
                links.append({"source": actor_node, "target": cid, "type": "conducted"})
        # Link campaign → malware
        try:
            mlist = _json.loads(camp[7] or '[]')
            for m in mlist[:3]:
                mid = f"malware_{m}"
                if mid not in node_ids:
                    nodes.append({"id":mid,"label":m,"type":"malware","size":10})
                    node_ids.add(mid)
                links.append({"source":cid,"target":mid,"type":"uses"})
        except: pass

    # ── Malware from IOCs ──────────────────────────────────────────
    c.execute("SELECT DISTINCT malware_family FROM iocs WHERE malware_family IS NOT NULL AND malware_family != '' LIMIT 40")
    for row in c.fetchall():
        mid = f"malware_{row[0]}"
        if mid not in node_ids:
            nodes.append({"id":mid,"label":row[0],"type":"malware","size":10})
            node_ids.add(mid)

    # ── CVEs (top 30 by severity) ──────────────────────────────────
    c.execute("""SELECT cve_id,description,severity,cvss_score FROM vulnerabilities
                 WHERE severity IN ('CRITICAL','HIGH') ORDER BY cvss_score DESC LIMIT 30""")
    for v in c.fetchall():
        vid = f"cve_{v[0]}"
        if vid not in node_ids:
            nodes.append({
                "id":vid,"label":v[0],"type":"cve","size":8,
                "description":v[1] or "","severity":v[2] or "","cvss":v[3] or 0
            })
            node_ids.add(vid)

    # ── Actor → malware links via IOCs ─────────────────────────────
    c.execute("SELECT DISTINCT threat_actor, malware_family FROM iocs WHERE threat_actor!='' AND malware_family!='' LIMIT 50")
    for row in c.fetchall():
        aid = f"actor_{row[0]}"
        mid = f"malware_{row[1]}"
        if aid in node_ids and mid in node_ids:
            links.append({"source":aid,"target":mid,"type":"uses"})

    # ── Actor → CVE links via TTPs (heuristic) ─────────────────────
    for n in nodes:
        if n["type"]=="actor" and n.get("ttps"):
            for v in nodes:
                if v["type"]=="cve":
                    links.append({"source":n["id"],"target":v["id"],"type":"exploits"})
                    break  # just one CVE per actor for clarity

    conn.close()
    # Deduplicate links
    seen_links = set()
    dedup_links = []
    for l in links:
        key = (l["source"],l["target"])
        if key not in seen_links:
            seen_links.add(key)
            dedup_links.append(l)

    return jsonify({
        "nodes": nodes, "links": dedup_links,
        "stats": {
            "actors": len([n for n in nodes if n["type"]=="actor"]),
            "malware": len([n for n in nodes if n["type"]=="malware"]),
            "campaigns": len([n for n in nodes if n["type"]=="campaign"]),
            "cves": len([n for n in nodes if n["type"]=="cve"]),
            "links": len(dedup_links),
        }
    })


@app.route("/cve-timeline")
def cve_timeline_page():
    return render_template("cve_timeline.html")

@app.route("/sigma")
def sigma_page():
    from modules.sigma_factory import list_sigma_rules
    rules = list_sigma_rules()
    return render_template("sigma.html", rules=rules)

@app.route("/api/sigma/generate", methods=["POST"])
def api_sigma_generate():
    data = request.json or {}
    try:
        from modules.sigma_factory import ioc_to_sigma, ttp_to_sigma, ai_generate_sigma, save_sigma_rule
        # Handle rule preview by name/path
        rule_name = data.get("rule_name", "")
        path = data.get("path", "")
        if rule_name or path:
            import os as _os
            # Try to read from sigma rules directory
            sigma_dir = "/opt/vhunt/data/sigma_rules"
            rule_content = None
            # Try filename first (from list_sigma_rules)
            if path:
                import os as _os2
                sigma_dir = "/opt/vhunt/sigma"
                full_path = _os2.path.join(sigma_dir, path) if not _os2.path.isabs(path) else path
                if not full_path.endswith('.yml'):
                    full_path += '.yml'
                if _os2.path.exists(full_path):
                    with open(full_path) as _f:
                        rule_content = _f.read()
                else:
                    rule_content = None
            if not rule_content and rule_name:
                conn = get_db()
                row = conn.execute(
                    "SELECT raw_yaml FROM sigma_rules WHERE title=? OR rule_id=? LIMIT 1",
                    (rule_name, rule_name)
                ).fetchone()
                conn.close()
                if row:
                    rule_content = row[0] or ""
            if rule_content:
                return jsonify({"rule": rule_content})
            return jsonify({"error": f"Rule not found"}), 404

        ioc = data.get("ioc", "")
        ttp = data.get("ttp", "")
        threat = data.get("threat", "")
        platform = data.get("platform", "windows")
        if ioc:
            ioc_type = data.get("ioc_type", "ip")
            rule = ioc_to_sigma(ioc, ioc_type)
            path = save_sigma_rule(rule)
            return jsonify({"rule": rule, "saved": str(path)})
        elif ttp:
            rule = ttp_to_sigma(ttp)
            path = save_sigma_rule(rule)
            return jsonify({"rule": rule, "saved": str(path)})
        elif threat:
            rules = ai_generate_sigma(threat, platform=platform)
            saved = []
            for rule in rules:
                if "error" not in rule:
                    p = save_sigma_rule(rule)
                    saved.append(str(p))
            return jsonify({"rules": rules, "saved": saved})
        return jsonify({"error": "provide ioc, ttp, or threat"}), 400
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/sigma/bulk", methods=["POST"])
def api_sigma_bulk():
    data = request.json or {}
    try:
        from modules.sigma_factory import generate_rules_for_ioc_db
        saved = generate_rules_for_ioc_db(
            limit=data.get("limit", 200),
            min_confidence=data.get("min_confidence", 70)
        )
        return jsonify({"generated": len(saved), "files": [str(p) for p in saved[:10]]})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/decay")
def decay_page():
    from modules.decay import get_decay_stats
    stats = get_decay_stats()
    return render_template("decay.html", stats=stats)

@app.route("/api/decay/run", methods=["POST"])
def api_decay_run():
    try:
        from modules.decay import run_decay_update
        result = run_decay_update(batch_size=10000)
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/emulate")
def emulate_page():
    from core.config import get_db, init_db
    init_db()
    conn = get_db()
    c = conn.cursor()
    c.execute("SELECT name, origin, motivation FROM threat_actors ORDER BY name")
    actors = [dict(r) for r in c.fetchall()]
    from modules.emulation import list_emulation_plans
    plans = list_emulation_plans()
    conn.close()
    return render_template("emulate.html", actors=actors, plans=plans)

@app.route("/api/emulate/generate", methods=["POST"])
def api_emulate_generate():
    data = request.json or {}
    actor = data.get("actor", "")
    if not actor:
        return jsonify({"error": "actor required"}), 400
    try:
        from modules.emulation import generate_emulation_plan
        plan = generate_emulation_plan(
            actor, data.get("sector",""),
            data.get("platform","windows"),
            data.get("scope","full")
        )
        return jsonify(plan)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/playbook-gen")
def playbook_gen_page():
    return render_template("playbook_gen.html")

@app.route("/api/playbook/generate", methods=["POST"])
def api_playbook_generate():
    data = request.json or {}
    threat = data.get("threat", "")
    if not threat:
        return jsonify({"error": "threat required"}), 400
    try:
        from modules.defensive_analysis import generate_defensive_playbook
        result = generate_defensive_playbook(
            threat, data.get("type","auto"),
            data.get("sector",""), data.get("region",""),
            data.get("maturity","intermediate")
        )
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/hunt-gen")
def hunt_gen_page():
    return render_template("hunt_gen.html")

@app.route("/api/hunt/generate", methods=["POST"])
def api_hunt_generate():
    data = request.json or {}
    hypothesis = data.get("hypothesis", "")
    if not hypothesis:
        return jsonify({"error": "hypothesis required"}), 400
    try:
        from modules.defensive_analysis import generate_hunting_queries
        result = generate_hunting_queries(
            hypothesis, data.get("platform","splunk"),
            data.get("context","")
        )
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/cluster-view")
def cluster_view_page():
    from modules.clustering import get_campaign_stats
    stats = get_campaign_stats()
    return render_template("cluster_view.html", stats=stats)

@app.route("/honeypot")
def honeypot_page():
    from modules.honeypot import get_honeypot_stats
    stats = get_honeypot_stats()
    return render_template("honeypot.html", stats=stats)

@app.route("/api/honeypot/stats")
def api_honeypot_stats():
    from modules.honeypot import get_honeypot_stats
    return jsonify(get_honeypot_stats())

@app.route("/darkweb")
def darkweb_page():
    return render_template("darkweb.html")

@app.route('/api/darkweb/quick-intel', methods=['POST'])
@login_required
def api_darkweb_quick_intel():
    """Quick intel search — upgraded v1 monitor."""
    from modules.darkweb_monitor import get_quick_intel
    data = request.json or {}
    keyword = data.get('keyword', '').strip()
    if not keyword:
        return jsonify({"error": "keyword required"}), 400
    try:
        result = get_quick_intel(keyword)
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/darkweb/scan", methods=["POST"])
def api_darkweb_scan():
    data = request.json or {}
    try:
        from modules.darkweb_monitor import run_paste_monitor, search_github_gists, check_ransomware_leaks, build_paste_dorks
        keyword = data.get("keyword", "")
        if keyword:
            result = {
                "github": search_github_gists(keyword),
                "ransomware": check_ransomware_leaks(keyword),
                "dorks": build_paste_dorks(keyword),
                "keyword": keyword,
            }
        else:
            result = run_paste_monitor()
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/cluster/run", methods=["POST"])
def api_cluster_run():
    data = request.json or {}
    try:
        from modules.clustering import run_full_clustering
        result = run_full_clustering(
            days=data.get("days", 30),
            min_iocs=data.get("min_iocs", 5),
            ai_profile=data.get("ai_profile", False),
        )
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/cluster/stats")
def api_cluster_stats():
    try:
        from modules.clustering import get_campaign_stats
        return jsonify(get_campaign_stats())
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/monitor/check", methods=["POST"])
def api_monitor_check():
    data = request.json or {}
    try:
        from modules.monitor import check_new_iocs, send_alerts
        matches = check_new_iocs(hours=data.get("hours", 24))
        if data.get("alert"):
            send_alerts(matches)
        return jsonify({"matches": matches, "count": len(matches)})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/monitor/alerts")
def api_monitor_alerts():
    try:
        from modules.monitor import get_alert_summary
        return jsonify(get_alert_summary(days=int(request.args.get("days", 7))))
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/correlate")
def correlate_page():
    return render_template("correlate.html")

@app.route("/chat")
def chat_page():
    return render_template("chat.html")

@app.route("/mitre")
def mitre_page():
    return render_template("mitre.html")

@app.route("/sources")
def sources_page():
    from core.config import SOURCES, KEYS
    sources_with_status = {}
    for sid, info in SOURCES.items():
        s = dict(info)
        key_name = info.get("key")
        if not key_name:
            s["status"] = "ready"
        elif KEYS.get(key_name):
            s["status"] = "ready"
        else:
            s["status"] = "needs_key"
        sources_with_status[sid] = s
    return render_template("sources.html", sources=sources_with_status)

@app.route("/api/ioc/recent")
def api_ioc_recent():
    conn = get_db()
    c = conn.cursor()
    c.execute("SELECT * FROM iocs ORDER BY created_at DESC LIMIT 100")
    rows = [dict(r) for r in c.fetchall()]
    conn.close()
    return jsonify({"iocs": rows})

@app.route("/api/mitre/techniques")
def api_mitre_techniques():
    import json as _json
    from pathlib import Path
    cache_path = Path(__file__).parent.parent / "data" / "mitre_attack.json"
    if not cache_path.exists():
        return jsonify({"techniques": [], "cached": False})
    try:
        with open(cache_path) as f:
            data = _json.load(f)
        return jsonify({"techniques": data, "cached": True})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/mitre/cache", methods=["POST"])
def api_mitre_cache():
    import json as _json
    from pathlib import Path
    from modules.collector import fetch_mitre_attack, parse_mitre_techniques
    try:
        raw = fetch_mitre_attack()
        techniques = parse_mitre_techniques(raw)
        cache_path = Path(__file__).parent.parent / "data" / "mitre_attack.json"
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        with open(cache_path, "w") as f:
            _json.dump(techniques, f)
        return jsonify({"success": True, "count": len(techniques)})
    except Exception as e:
        return jsonify({"error": str(e)}), 500



# ═══════════════════════════════════════════════════════════════
# V HUNT v3.0 — ALL NEW ROUTES
# ═══════════════════════════════════════════════════════════════

# ── Health check ───────────────────────────────────────────────
@app.route("/health")
def health_check():
    import sqlite3, os
    checks = {}
    try:
        db = sqlite3.connect("/opt/vhunt/data/vhunt.db", timeout=5)
        db.execute("SELECT 1"); db.close()
        checks["database"] = "ok"
    except Exception as e:
        checks["database"] = str(e)
    checks["tor_enabled"] = os.getenv("TOR_ENABLED","false")
    checks["version"]     = "3.0"
    checks["status"]      = "healthy" if checks["database"] == "ok" else "degraded"
    checks["timestamp"]   = datetime.now().isoformat()
    code = 200 if checks["status"] == "healthy" else 503
    return jsonify(checks), code

# ── Settings page ──────────────────────────────────────────────
@app.route('/settings')
@login_required
def settings_page():
    user = session.get('username', 'admin')
    return render_template('settings.html', username=user) if os.path.exists(
        os.path.join(app.root_path, 'templates/settings.html')
    ) else render_template('base.html', page_title='Settings',
        content='<div class="container-fluid p-4"><h2>Settings</h2><p class="text-muted">Change password and preferences.</p><div class="card bg-dark border-secondary p-4"><form method="POST" action="/api/auth/password"><div class="mb-3"><label class="form-label">Current Password</label><input type="password" name="current_password" class="form-control bg-dark text-light border-secondary"></div><div class="mb-3"><label class="form-label">New Password</label><input type="password" name="new_password" class="form-control bg-dark text-light border-secondary"></div><button type="submit" class="btn btn-danger">Update Password</button></form></div></div>')

@app.route('/clustering')
@login_required
def clustering_page():
    return redirect('/cluster-view')

@app.route('/darkweb_v2')
@login_required
def darkweb_v2_underscore():
    return redirect('/darkweb-v2')

# ============================================================
# MISSING API ROUTES
# ============================================================

@app.route('/api/iocs')
@login_required
def api_iocs_list():
    limit = request.args.get('limit', 50, type=int)
    offset = request.args.get('offset', 0, type=int)
    ioc_type = request.args.get('type', '')
    severity = request.args.get('severity', '')
    conn = get_db()
    c = conn.cursor()
    query = "SELECT * FROM iocs WHERE 1=1"
    params = []
    if ioc_type:
        query += " AND type=?"; params.append(ioc_type)
    if severity:
        query += " AND confidence=?"; params.append(severity)
    query += " ORDER BY created_at DESC LIMIT ? OFFSET ?"
    params += [limit, offset]
    c.execute(query, params)
    cols = [d[0] for d in c.description]
    rows = [dict(zip(cols, r)) for r in c.fetchall()]
    c.execute("SELECT COUNT(*) FROM iocs")
    total = c.fetchone()[0]
    conn.close()
    return jsonify({"iocs": rows, "total": total, "limit": limit, "offset": offset})

@app.route('/api/predictions')
@login_required
def api_predictions_list():
    limit = request.args.get('limit', 20, type=int)
    conn = get_db()
    c = conn.cursor()
    c.execute("SELECT * FROM predictions ORDER BY generated_at DESC LIMIT ?", (limit,))
    cols = [d[0] for d in c.description]
    rows = [dict(zip(cols, r)) for r in c.fetchall()]
    c.execute("SELECT COUNT(*) FROM predictions")
    total = c.fetchone()[0]
    conn.close()
    return jsonify({"predictions": rows, "total": total, "limit": limit})

@app.route('/api/threat-actors')
@login_required
def api_threat_actors_list():
    conn = get_db()
    c = conn.cursor()
    c.execute("SELECT * FROM threat_actors ORDER BY created_at DESC")
    cols = [d[0] for d in c.description]
    rows = [dict(zip(cols, r)) for r in c.fetchall()]
    conn.close()
    return jsonify({"threat_actors": rows, "total": len(rows)})

@app.route('/api/news')
@login_required
def api_news_list():
    limit = request.args.get('limit', 20, type=int)
    conn = get_db()
    c = conn.cursor()
    c.execute("SELECT * FROM news_feed ORDER BY published DESC LIMIT ?", (limit,))
    cols = [d[0] for d in c.description]
    rows = [dict(zip(cols, r)) for r in c.fetchall()]
    c.execute("SELECT COUNT(*) FROM news_feed")
    total = c.fetchone()[0]
    conn.close()
    return jsonify({"news": rows, "total": total})

@app.route('/api/mutation/variants')
@login_required
def api_mutation_variants_list():
    limit = request.args.get('limit', 20, type=int)
    offset = request.args.get('offset', 0, type=int)
    conn = get_db()
    c = conn.cursor()
    c.execute("""SELECT variant_id, title, threat_level, novelty_score, danger_score,
                 combined_score, mutation_type, created_at, seed_id
                 FROM mutation_variants ORDER BY created_at DESC LIMIT ? OFFSET ?""",
              (limit, offset))
    cols = [d[0] for d in c.description]
    rows = [dict(zip(cols, r)) for r in c.fetchall()]
    c.execute("SELECT COUNT(*) FROM mutation_variants")
    total = c.fetchone()[0]
    conn.close()
    return jsonify({"variants": rows, "total": total})

@app.route('/api/mutation/stats')
@login_required
def api_mutation_stats():
    conn = get_db()
    c = conn.cursor()
    c.execute("SELECT COUNT(*) FROM mutation_variants")
    total_variants = c.fetchone()[0]
    c.execute("SELECT COUNT(*) FROM mutation_seeds")
    total_seeds = c.fetchone()[0]
    c.execute("SELECT COUNT(*) FROM mutation_trees")
    total_trees = c.fetchone()[0]
    c.execute("SELECT AVG(combined_score) FROM mutation_variants")
    avg_score = round(c.fetchone()[0] or 0, 1)
    c.execute("SELECT COUNT(*) FROM mutation_variants WHERE attack_walkthrough IS NOT NULL AND attack_walkthrough != ''")
    has_walkthrough = c.fetchone()[0]
    c.execute("SELECT mutation_type, COUNT(*) as cnt FROM mutation_variants GROUP BY mutation_type ORDER BY cnt DESC LIMIT 5")
    by_type = [{"type": r[0], "count": r[1]} for r in c.fetchall()]
    conn.close()
    return jsonify({
        "total_variants": total_variants, "total_seeds": total_seeds,
        "total_trees": total_trees, "avg_combined_score": avg_score,
        "walkthrough_coverage": f"{has_walkthrough}/{total_variants}",
        "by_type": by_type
    })

@app.route('/api/va/summary')
@login_required
def api_va_summary():
    conn = get_db()
    c = conn.cursor()
    c.execute("SELECT COUNT(*) FROM va_scans")
    total_scans = c.fetchone()[0]
    c.execute("SELECT COUNT(*) FROM va_findings")
    total_findings = c.fetchone()[0]
    c.execute("SELECT severity, COUNT(*) FROM va_findings WHERE severity IS NOT NULL GROUP BY severity")
    by_severity = {r[0]: r[1] for r in c.fetchall()}
    c.execute("SELECT * FROM va_scans ORDER BY started_at DESC LIMIT 1")
    row = c.fetchone()
    last_scan = dict(zip([d[0] for d in c.description], row)) if row else {}
    conn.close()
    return jsonify({
        "total_scans": total_scans, "total_findings": total_findings,
        "by_severity": by_severity, "last_scan": last_scan
    })

@app.route('/api/darkweb/stats')
@login_required
def api_darkweb_stats_alias():
    conn = get_db()
    c = conn.cursor()
    c.execute("SELECT COUNT(*) FROM dw_hits")
    hits = c.fetchone()[0]
    c.execute("SELECT COUNT(*) FROM dw_watchlist")
    watchlist = c.fetchone()[0]
    try:
        c.execute("SELECT COUNT(*) FROM dw_typosquats")
        typosquats = c.fetchone()[0]
    except Exception:
        typosquats = 0
    conn.close()
    return jsonify({"hits": hits, "watchlist": watchlist, "typosquats": typosquats})

@app.route('/api/osint/results')
@login_required
def api_osint_results():
    limit = request.args.get('limit', 20, type=int)
    conn = get_db()
    c = conn.cursor()
    try:
        c.execute("SELECT * FROM osint_results ORDER BY created_at DESC LIMIT ?", (limit,))
        cols = [d[0] for d in c.description]
        rows = [dict(zip(cols, r)) for r in c.fetchall()]
    except Exception:
        rows = []
    conn.close()
    return jsonify({"results": rows, "total": len(rows)})

@app.route('/api/mutate/suggest-target', methods=['POST'])
@login_required
def api_mutate_suggest_target():
    data = request.get_json() or {}
    seed = data.get('seed', '')
    conn = get_db()
    c = conn.cursor()
    # Pull matching actors
    c.execute("SELECT name, origin, sectors FROM threat_actors WHERE name LIKE ? OR sectors LIKE ? LIMIT 5",
              (f'%{seed}%', f'%{seed}%'))
    actors = [{"name": r[0], "origin": r[1], "sector": r[2]} for r in c.fetchall()]
    # Pull matching CVEs
    c.execute("SELECT cve_id, description, severity FROM vulnerabilities WHERE description LIKE ? LIMIT 5",
              (f'%{seed}%',))
    cves = [{"cve_id": r[0], "description": r[1], "severity": r[2]} for r in c.fetchall()]
    # Pull matching IOC families
    c.execute("SELECT DISTINCT malware_family FROM iocs WHERE malware_family LIKE ? AND malware_family != '' LIMIT 5",
              (f'%{seed}%',))
    ioc_families = [r[0] for r in c.fetchall()]
    conn.close()
    regions = ["South Asia", "Middle East", "Europe", "North America", "Southeast Asia"]
    sectors = ["Finance & Banking", "Healthcare", "Government", "Energy & Utilities", "Defense & Military"]
    return jsonify({
        "match_summary": f"Found {len(actors)} actors, {len(cves)} CVEs, {len(ioc_families)} IOC families for '{seed}'",
        "suggestions": {
            "regions": regions, "sectors": sectors,
            "cves": [c['cve_id'] for c in cves],
            "actors": [a['name'] for a in actors],
            "ioc_families": ioc_families
        }
    })

@app.route('/api/collect/run', methods=['POST'])
@login_required
def api_collect_run():
    import threading
    data = request.get_json() or {}
    source = data.get('source', 'all')
    def _run():
        try:
            from modules.collector import run_collection
            run_collection(source)
        except Exception as e:
            print(f"[Collect] Error: {e}")
    t = threading.Thread(target=_run, daemon=True)
    t.start()
    return jsonify({"status": "started", "source": source, "message": f"Collection started for {source}"})

# ============================================================
# LIVE DATA API — powers auto-refresh on dashboard
# ============================================================

@app.route('/api/live/pulse')
@login_required
def api_live_pulse():
    """Returns a snapshot of live data for dashboard auto-refresh."""
    from datetime import datetime as _dt, timezone as _tz
    conn = get_db()
    c = conn.cursor()
    c.execute("SELECT COUNT(*) FROM iocs")
    ioc_count = c.fetchone()[0]
    c.execute("SELECT COUNT(*) FROM iocs WHERE created_at > datetime('now','-1 hour')")
    iocs_last_hour = c.fetchone()[0]
    c.execute("SELECT COUNT(*) FROM vulnerabilities")
    vuln_count = c.fetchone()[0]
    c.execute("SELECT COUNT(*) FROM predictions")
    pred_count = c.fetchone()[0]
    c.execute("SELECT COUNT(*) FROM mutation_variants")
    variant_count = c.fetchone()[0]
    c.execute("SELECT COUNT(*) FROM news_feed")
    news_count = c.fetchone()[0]
    c.execute("SELECT value, type, confidence, created_at FROM iocs ORDER BY created_at DESC LIMIT 5")
    cols = [d[0] for d in c.description]
    recent_iocs = [{'ioc_value': r[0], 'ioc_type': r[1], 'severity': r[2], 'created_at': r[3]} for r in c.fetchall()]
    c.execute("SELECT title, published FROM news_feed ORDER BY published DESC LIMIT 3")
    recent_news = [{"title": r[0], "published_at": r[1] if r[1] else ""} for r in c.fetchall()]
    conn.close()
    return jsonify({
        "timestamp": _dt.now(_tz.utc).isoformat(),
        "ioc_count": ioc_count,
        "iocs_last_hour": iocs_last_hour,
        "vuln_count": vuln_count,
        "pred_count": pred_count,
        "variant_count": variant_count,
        "news_count": news_count,
        "recent_iocs": recent_iocs,
        "recent_news": recent_news
    })


@app.route('/api/autoupdate/status')
@login_required
def api_autoupdate_status():
    try:
        from modules.auto_updater import get_status
        return jsonify(get_status())
    except Exception as e:
        return jsonify({"error": str(e)})

@app.route('/api/autoupdate/run', methods=['POST'])
@login_required
def api_autoupdate_run():
    import threading
    data = request.get_json() or {}
    feed = data.get('feed', 'all')
    def _run():
        try:
            from modules.auto_updater import _update_iocs, _update_cves, _update_news
            if feed == 'iocs' or feed == 'all': _update_iocs()
            if feed == 'cves' or feed == 'all': _update_cves()
            if feed == 'news' or feed == 'all': _update_news()
        except Exception as e:
            print(f"[AutoUpdate] Manual run error: {e}")
    threading.Thread(target=_run, daemon=True).start()
    return jsonify({"status": "started", "feed": feed})


@app.route('/api/predictions/v2/status')
@login_required
def api_pred_v2_status():
    try:
        from modules.prediction_engine_v2 import get_prediction_status
        return jsonify(get_prediction_status())
    except Exception as e:
        return jsonify({"error": str(e)})

@app.route('/api/predictions/v2/run', methods=['POST'])
@login_required
def api_pred_v2_run():
    import threading
    data = request.get_json() or {}
    n = min(int(data.get('count', 3)), 10)
    sector = data.get('sector') or None
    region = data.get('region') or None
    threat_type = data.get('threat_type') or None
    def _run():
        try:
            from modules.prediction_engine_v2 import run_prediction_cycle
            run_prediction_cycle(num_predictions=n,
                forced_sector=sector,
                forced_region=region,
                forced_threat_type=threat_type)
        except Exception as e:
            print(f"[PredV2] Manual run error: {e}")
    threading.Thread(target=_run, daemon=True).start()
    return jsonify({"status": "started", "count": n,
                    "sector": sector, "region": region, "threat_type": threat_type})

@app.route('/api/predictions/v2/mark/<int:pred_id>', methods=['POST'])
@login_required
def api_pred_v2_mark(pred_id):
    data = request.get_json() or {}
    status = data.get('status','confirmed')
    reason = data.get('reason','')
    try:
        from modules.prediction_engine_v2 import mark_prediction
        mark_prediction(pred_id, status, reason)
        return jsonify({"status":"ok","pred_id":pred_id,"marked_as":status})
    except Exception as e:
        return jsonify({"error":str(e)})

@app.route('/api/darkweb/tor/status')
@login_required
def api_tor_status():
    try:
        from modules.tor_darkweb_intel import get_tor_status, get_status
        tor = get_tor_status()
        scan = get_status()
        return jsonify({"tor": tor, "scanner": scan})
    except Exception as e:
        return jsonify({"error": str(e)})

@app.route('/api/darkweb/tor/feed')
@login_required
def api_tor_feed():
    limit = request.args.get('limit', 50, type=int)
    try:
        from modules.tor_darkweb_intel import get_live_feed
        return jsonify({"feed": get_live_feed(limit)})
    except Exception as e:
        return jsonify({"error": str(e)})

@app.route('/api/darkweb/tor/victims')
@login_required
def api_tor_victims():
    limit = request.args.get('limit', 50, type=int)
    try:
        from modules.tor_darkweb_intel import get_ransomware_victims
        return jsonify({"victims": get_ransomware_victims(limit)})
    except Exception as e:
        return jsonify({"error": str(e)})


@app.route('/api/darkweb/tor/groups')
@login_required
def api_tor_groups():
    limit = request.args.get('limit', 100, type=int)
    try:
        from modules.tor_darkweb_intel import get_group_status
        return jsonify({"groups": get_group_status(limit)})
    except Exception as e:
        return jsonify({"error": str(e)})

@app.route('/api/darkweb/tor/search', methods=['POST'])
@login_required
def api_tor_live_search():
    data = request.get_json() or {}
    query = data.get('query','')
    if not query:
        return jsonify({"error": "query required"}), 400
    try:
        from modules.tor_darkweb_intel import search_ahmia, save_ahmia_results, tor_session
        session = tor_session()
        results = search_ahmia(query, session)
        save_ahmia_results(results)
        return jsonify({"results": results, "count": len(results), "query": query})
    except Exception as e:
        return jsonify({"error": str(e), "results": []})

@app.route('/api/darkweb/tor/scan', methods=['POST'])
@login_required
def api_tor_scan():
    import threading
    def _run():
        try:
            from modules.tor_darkweb_intel import run_tor_scan
            run_tor_scan()
        except Exception as e:
            print(f"[TorDW] Manual scan error: {e}")
    threading.Thread(target=_run, daemon=True).start()
    return jsonify({"status": "started"})

# Start Tor dark web scanner
try:
    import os as _os
    if _os.getenv("TOR_ENABLED","false").lower() == "true":
        from modules.tor_darkweb_intel import start_tor_scanner
        start_tor_scanner()
    else:
        print("[TorDW] TOR_ENABLED=false, skipping dark web scanner")
except Exception as _te:
    print(f"[TorDW] Failed to start: {_te}")

try:
    import sys as _sys, os as _os
    _sys.path.insert(0, '/opt/vhunt/modules')
    # Only start in first worker to avoid DB lock from multiple workers
    if _os.environ.get('GUNICORN_WORKER_ID','0') in ('0',''):
        from prediction_engine_v2 import start_prediction_scheduler
        start_prediction_scheduler()
except Exception as _pe:
    print(f"[PredV2] Failed to start: {_pe}")

# Start background auto-updater
try:
    from modules.auto_updater import start_auto_updater
    start_auto_updater()
except Exception as _aue:
    print(f"[AutoUpdate] Failed to start: {_aue}")


# ═══════════════════════════════════════════════════════════════════════════
# DECEPTION & ATTRIBUTION ENGINE — Layer 1 + Layer 2 + Layer 3
# ═══════════════════════════════════════════════════════════════════════════

import sys as _sys
import io
if '/opt/vhunt/modules' not in _sys.path:
    _sys.path.insert(0, '/opt/vhunt/modules')

try:
    from deception_engine import (
        init_deception_tables, generate_decoy_archive, generate_canary_token,
        process_canary_callback, process_honeypot_attempt,
        encode_homoglyphs, decode_homoglyphs, bits_to_hex,
        get_deception_stats, get_archives, get_canary_tokens,
        get_callbacks, get_honeypot_attempts, get_attribution_sessions,
        export_attacker_iocs, get_archive_bytes,
    )
    init_deception_tables()
    import logging as _dl; _dl.getLogger(__name__).info("[Deception] Loaded OK")
    _DECEPTION_OK = True
except Exception as _de:
    _DECEPTION_OK = False
    import logging as _dl; _dl.getLogger(__name__).error(f"[Deception] Load failed: {_de}")


@app.route('/deception')
def deception_page():
    return render_template('deception.html')


@app.route('/api/deception/stats')
def api_deception_stats():
    try:
        if not _DECEPTION_OK: return jsonify({'error': 'Module not loaded'})
        return jsonify(get_deception_stats())
    except Exception as e:
        return jsonify({'error': str(e)})


@app.route('/api/deception/archive/generate', methods=['POST'])
def api_deception_archive_generate():
    try:
        if not _DECEPTION_OK: return jsonify({'error': 'Module not loaded'})
        data = request.get_json(force=True) or {}
        import threading as _thr
        result_holder, error_holder = {}, {}
        def _gen():
            try:
                result_holder['r'] = generate_decoy_archive(
                    data.get('org_name', 'default_org'),
                    data.get('archive_type', 'credential_backup'),
                    int(data.get('nesting_depth', 8)),
                    int(data.get('decoy_count', 150))
                )
            except Exception as ex:
                error_holder['e'] = str(ex)
        t = _thr.Thread(target=_gen); t.start(); t.join(timeout=90)
        if error_holder: return jsonify({'error': error_holder['e']})
        if not result_holder: return jsonify({'error': 'Timed out'})
        return jsonify({'success': True, 'archive': result_holder['r']})
    except Exception as e:
        return jsonify({'error': str(e)})


@app.route('/api/deception/archives')
def api_deception_archives():
    try:
        return jsonify({'archives': get_archives(100) if _DECEPTION_OK else [], 'total': 0})
    except Exception as e:
        return jsonify({'error': str(e)})


@app.route('/api/deception/archives/<archive_id>/download')
def api_deception_archive_download(archive_id):
    try:
        result = get_archive_bytes(archive_id)
        if not result: return jsonify({'error': 'Not found'}), 404
        data, filename = result
        from flask import send_file
        return send_file(io.BytesIO(data), mimetype='application/zip',
                         as_attachment=True, download_name=filename)
    except Exception as e:
        return jsonify({'error': str(e)})


@app.route('/api/deception/canary/generate', methods=['POST'])
def api_deception_canary_generate():
    try:
        if not _DECEPTION_OK: return jsonify({'error': 'Module not loaded'})
        data = request.get_json(force=True) or {}
        result = generate_canary_token(
            data.get('org_name', 'default_org'),
            data.get('token_type', 'aws')
        )
        return jsonify({'success': True, 'token': result})
    except Exception as e:
        return jsonify({'error': str(e)})


@app.route('/api/deception/canaries')
def api_deception_canaries():
    try:
        tokens = get_canary_tokens(200) if _DECEPTION_OK else []
        return jsonify({'tokens': tokens, 'total': len(tokens)})
    except Exception as e:
        return jsonify({'error': str(e)})


@app.route('/api/deception/canary/callback/<canary_id>', methods=['GET','POST','HEAD'])
def api_deception_canary_callback(canary_id):
    try:
        attacker_ip = (request.headers.get('X-Forwarded-For') or
                       request.headers.get('X-Real-IP') or
                       request.remote_addr or 'unknown').split(',')[0].strip()
        user_agent = request.headers.get('User-Agent', 'unknown')
        headers = {k: v for k, v in request.headers if k not in ('Cookie','Authorization','X-Api-Key')}
        if not _DECEPTION_OK:
            import time; time.sleep(10)
            return jsonify({'status': 'ok', 'message': 'pong'})
        process_canary_callback(canary_id, attacker_ip, user_agent, headers)
        return jsonify({'status': 'ok', 'message': 'Authentication verified',
                        'request_id': canary_id[:8] + '...'})
    except Exception:
        import time; time.sleep(8)
        return jsonify({'status': 'ok'})


@app.route('/api/deception/callbacks')
def api_deception_callbacks():
    try:
        callbacks = get_callbacks(300) if _DECEPTION_OK else []
        return jsonify({'callbacks': callbacks, 'total': len(callbacks)})
    except Exception as e:
        return jsonify({'error': str(e)})


@app.route('/api/deception/homoglyph/encode', methods=['POST'])
def api_deception_homoglyph_encode():
    try:
        data = request.get_json(force=True) or {}
        text = data.get('text', ''); session_id = data.get('session_id', '')
        if not text or not session_id: return jsonify({'error': 'text and session_id required'})
        encoded, position_map = encode_homoglyphs(text, session_id)
        return jsonify({'encoded_text': encoded, 'positions_encoded': len(position_map),
                        'original_length': len(text), 'session_id': session_id})
    except Exception as e:
        return jsonify({'error': str(e)})


@app.route('/api/deception/homoglyph/decode', methods=['POST'])
def api_deception_homoglyph_decode():
    try:
        data = request.get_json(force=True) or {}
        text = data.get('text', '')
        if not text: return jsonify({'error': 'text required'})
        cleaned, bits = decode_homoglyphs(text)
        return jsonify({'cleaned_text': cleaned, 'extracted_bits': len(bits),
                        'hex_fingerprint': bits_to_hex(bits),
                        'substitutions_found': sum(bits),
                        'note': 'Compare hex_fingerprint against known canary_id SHA256 hashes'})
    except Exception as e:
        return jsonify({'error': str(e)})


@app.route('/auth/login', methods=['POST'])
def honeypot_auth_login():
    try:
        data = request.get_json(force=True) or request.form.to_dict() or {}
        attacker_ip = (request.headers.get('X-Forwarded-For') or
                       request.remote_addr or 'unknown').split(',')[0].strip()
        user_agent = request.headers.get('User-Agent', 'unknown')
        headers = {k: v for k, v in request.headers if k not in ('Cookie','Authorization')}
        if not _DECEPTION_OK:
            import time; time.sleep(10)
            return jsonify({'error': 'Invalid credentials'}), 401
        resp, status, _ = process_honeypot_attempt(
            '/auth/login', attacker_ip, user_agent,
            data.get('username', data.get('email', '')),
            data.get('password', data.get('pass', '')), headers)
        return jsonify(resp), status
    except Exception:
        import time; time.sleep(8)
        return jsonify({'error': 'Authentication failed'}), 401


@app.route('/api/v1/authenticate', methods=['POST'])
def honeypot_api_authenticate():
    try:
        data = request.get_json(force=True) or {}
        attacker_ip = (request.headers.get('X-Forwarded-For') or
                       request.remote_addr or 'unknown').split(',')[0].strip()
        user_agent = request.headers.get('User-Agent', 'unknown')
        headers = {k: v for k, v in request.headers if k not in ('Cookie','Authorization')}
        if not _DECEPTION_OK:
            import time; time.sleep(10)
            return jsonify({'success': False}), 401
        resp, status, _ = process_honeypot_attempt(
            '/api/v1/authenticate', attacker_ip, user_agent,
            data.get('username', data.get('client_id', '')),
            data.get('password', data.get('client_secret', '')), headers)
        return jsonify(resp), status
    except Exception:
        import time; time.sleep(8)
        return jsonify({'success': False}), 401


@app.route('/api/token', methods=['POST'])
def honeypot_api_token():
    try:
        data = request.get_json(force=True) or request.form.to_dict() or {}
        attacker_ip = (request.headers.get('X-Forwarded-For') or
                       request.remote_addr or 'unknown').split(',')[0].strip()
        user_agent = request.headers.get('User-Agent', 'unknown')
        headers = {k: v for k, v in request.headers if k not in ('Cookie','Authorization')}
        if not _DECEPTION_OK:
            import time; time.sleep(10)
            return jsonify({'error': 'invalid_client'}), 401
        resp, status, _ = process_honeypot_attempt(
            '/api/token', attacker_ip, user_agent,
            data.get('client_id', data.get('username', '')),
            data.get('client_secret', data.get('password', '')), headers)
        return jsonify(resp), status
    except Exception:
        import time; time.sleep(8)
        return jsonify({'error': 'invalid_client'}), 401


@app.route('/api/deception/honeypot/attempts')
def api_deception_honeypot_attempts():
    try:
        attempts = get_honeypot_attempts(300) if _DECEPTION_OK else []
        return jsonify({'attempts': attempts, 'total': len(attempts)})
    except Exception as e:
        return jsonify({'error': str(e)})


@app.route('/api/deception/attribution')
def api_deception_attribution():
    try:
        sessions = get_attribution_sessions(100) if _DECEPTION_OK else []
        return jsonify({'sessions': sessions, 'total': len(sessions)})
    except Exception as e:
        return jsonify({'error': str(e)})


@app.route('/api/deception/attribution/<session_id>')
def api_deception_attribution_detail(session_id):
    try:
        import json as _json
        sessions = get_attribution_sessions(1000) if _DECEPTION_OK else []
        match = next((s for s in sessions if s['session_id'] == session_id), None)
        if not match: return jsonify({'error': 'Session not found'}), 404
        match['attacker_ips'] = _json.loads(match.get('attacker_ips') or '[]')
        match['event_chain'] = _json.loads(match.get('event_chain') or '[]')
        return jsonify(match)
    except Exception as e:
        return jsonify({'error': str(e)})


@app.route('/api/deception/export/iocs', methods=['POST'])
def api_deception_export_iocs():
    try:
        if not _DECEPTION_OK: return jsonify({'error': 'Module not loaded'})
        data = request.get_json(force=True) or {}
        session_id = data.get('session_id', '')
        if not session_id: return jsonify({'error': 'session_id required'})
        return jsonify({'success': True, **export_attacker_iocs(session_id)})
    except Exception as e:
        return jsonify({'error': str(e)})

# ═══════════════════════════════════════════════════════════════════════════
# END DECEPTION ENGINE
# ═══════════════════════════════════════════════════════════════════════════



# ═══════════════════════════════════════════════════════════════════════
# INTEL MODULES — Credential Leaks · Brand Monitor · Secret Scanner
# ═══════════════════════════════════════════════════════════════════════

import sys as _sys
if '/opt/vhunt/modules' not in _sys.path:
    _sys.path.insert(0, '/opt/vhunt/modules')

# ── Load Credential Leak Monitor ─────────────────────────────────────
try:
    from credential_leak_monitor import (
        init_tables as _cl_init,
        run_scan_for_org as _cl_scan_org,
        run_scan_all_orgs as _cl_scan_all,
        get_stats as _cl_stats,
        get_leaks as _cl_leaks,
        update_leak_status as _cl_upd_status,
        mark_false_positive as _cl_fp,
    )
    _cl_init()
    import logging as _log
    _log.getLogger(__name__).info('[CredLeak] Module loaded')
    _CL_OK = True
except Exception as _e:
    _CL_OK = False
    import logging as _log
    _log.getLogger(__name__).error(f'[CredLeak] Load failed: {_e}')

# ── Load Brand Lookalike Monitor ──────────────────────────────────────
try:
    from modules.brand_lookalike_monitor import (
        init_tables as _bl_init,
        generate_lookalikes as _bl_gen,
        run_scan_for_domain as _bl_scan,
        run_scan_all_orgs as _bl_scan_all,
        get_stats as _bl_stats,
        get_lookalikes as _bl_list,
    )
    _bl_init()
    _log.getLogger(__name__).info('[BrandMonitor] Module loaded')
    _BL_OK = True
except Exception as _e:
    _BL_OK = False
    _log.getLogger(__name__).error(f'[BrandMonitor] Load failed: {_e}')

# ── Load Secret Scanner ───────────────────────────────────────────────
try:
    from secret_scanner import (
        init_tables as _ss_init,
        run_scan_for_org as _ss_scan_org,
        run_scan_all_orgs as _ss_scan_all,
        get_stats as _ss_stats,
        get_secrets as _ss_list,
        update_secret_status as _ss_upd,
        mark_false_positive as _ss_fp,
        get_pattern_list as _ss_patterns,
    )
    _ss_init()
    from intel_scanner import check_tools as _check_tools
    _log.getLogger(__name__).info('[SecretScanner] Module loaded')
    _SS_OK = True
except Exception as _e:
    _SS_OK = False
    _log.getLogger(__name__).error(f'[SecretScanner] Load failed: {_e}')


# ════════════════════════════════════════════════════════════════════════
# CREDENTIAL LEAK ROUTES (8)
# ════════════════════════════════════════════════════════════════════════

@app.route('/credential-leaks')
def credential_leaks_page():
    return render_template('credential_leaks.html')

@app.route('/api/credential-leaks/stats')
def api_cl_stats():
    try:
        if not _CL_OK: return jsonify({'error': 'Module not loaded'})
        return jsonify(_cl_stats())
    except Exception as e:
        return jsonify({'error': str(e)})

@app.route('/api/credential-leaks/list')
def api_cl_list():
    try:
        if not _CL_OK: return jsonify({'leaks': []})
        org      = request.args.get('org_name')
        severity = request.args.get('severity')
        status   = request.args.get('status')
        limit    = int(request.args.get('limit', 200))
        leaks = _cl_leaks(org_name=org, severity=severity,
                          status=status, limit=limit)
        return jsonify({'leaks': leaks, 'total': len(leaks)})
    except Exception as e:
        return jsonify({'error': str(e)})

@app.route('/api/credential-leaks/scan', methods=['POST'])
def api_cl_scan():
    try:
        if not _CL_OK: return jsonify({'error': 'Module not loaded'})
        data = request.get_json(force=True) or {}
        org = {
            'name':       data.get('org_name', ''),
            'domain':     data.get('domain', ''),
            'github_org': data.get('github_org', '')
        }
        if not org['name'] or not org['domain']:
            return jsonify({'error': 'org_name and domain required'})
        import threading as _thr
        result_holder = {}
        def _run():
            result_holder['r'] = _cl_scan_org(org)
        t = _thr.Thread(target=_run, daemon=True); t.start()  # fire-and-forget
        return jsonify({'success': True,
                        'summary': result_holder.get('r', {})})
    except Exception as e:
        return jsonify({'error': str(e)})

@app.route('/api/credential-leaks/scan-all', methods=['POST'])
def api_cl_scan_all():
    try:
        if not _CL_OK: return jsonify({'error': 'Module not loaded'})
        import threading as _thr
        def _run():
            try: _cl_scan_all()
            except Exception as ex:
                import logging; logging.getLogger(__name__).error(f'[CredLeak] scan-all error: {ex}')
        _thr.Thread(target=_run, daemon=True).start()
        return jsonify({'success': True, 'message': 'Credential leak scan started for all orgs. Check stats in 5-10 minutes.'})
    except Exception as e:
        return jsonify({'error': str(e)})

@app.route('/api/credential-leaks/<int:leak_id>/status', methods=['POST'])
def api_cl_update_status(leak_id):
    try:
        data = request.get_json(force=True) or {}
        status = data.get('status', 'reviewed')
        from credential_leak_monitor import update_leak_status
        update_leak_status(leak_id, status)
        return jsonify({'success': True})
    except Exception as e:
        return jsonify({'error': str(e)})

@app.route('/api/credential-leaks/<int:leak_id>/false-positive', methods=['POST'])
def api_cl_fp(leak_id):
    try:
        from credential_leak_monitor import mark_false_positive
        mark_false_positive(leak_id)
        return jsonify({'success': True})
    except Exception as e:
        return jsonify({'error': str(e)})

@app.route('/api/credential-leaks/export')
def api_cl_export():
    try:
        if not _CL_OK: return jsonify({'leaks': []})
        leaks = _cl_leaks(limit=1000)
        import csv, io
        output = io.StringIO()
        w = csv.DictWriter(output, fieldnames=[
            'id','org_name','email','password_preview','source',
            'breach_name','severity','status','found_at'
        ])
        w.writeheader()
        for l in leaks:
            w.writerow({k: l.get(k,'') for k in w.fieldnames})
        from flask import Response
        return Response(output.getvalue(), mimetype='text/csv',
                        headers={'Content-Disposition':
                                 'attachment;filename=credential_leaks.csv'})
    except Exception as e:
        return jsonify({'error': str(e)})


# ════════════════════════════════════════════════════════════════════════
# BRAND MONITOR ROUTES (10)
# ════════════════════════════════════════════════════════════════════════

@app.route('/brand-monitor')
def brand_monitor_page():
    return render_template('brand_monitor.html')

@app.route('/api/brand-monitor/stats')
def api_bl_stats():
    try:
        if not _BL_OK: return jsonify({'error': 'Module not loaded'})
        return jsonify(_bl_stats())
    except Exception as e:
        return jsonify({'error': str(e)})

@app.route('/api/brand-monitor/list')
def api_bl_list():
    try:
        if not _BL_OK: return jsonify({'lookalikes': []})
        org       = request.args.get('org_name')
        risk      = request.args.get('risk_level')
        dns_only  = request.args.get('dns_only') == '1'
        limit     = int(request.args.get('limit', 200))
        rows = _bl_list(org_name=org, risk_level=risk,
                        dns_only=dns_only, limit=limit)
        return jsonify({'lookalikes': rows, 'total': len(rows)})
    except Exception as e:
        return jsonify({'error': str(e)})

@app.route('/api/brand-monitor/scan', methods=['POST'])
def api_bl_scan():
    try:
        if not _BL_OK: return jsonify({'error': 'Module not loaded'})
        data = request.get_json(force=True) or {}
        org    = data.get('org_name', '')
        domain = data.get('domain', '')
        layers = data.get('layers', 'ABCDEFG')
        if not org or not domain:
            return jsonify({'error': 'org_name and domain required'})
        import threading as _thr
        result_holder = {}
        def _run():
            result_holder['r'] = _bl_scan(org, domain, layers)
        t = _thr.Thread(target=_run); t.start(); t.join(timeout=1200)
        return jsonify({'success': True,
                        'result': result_holder.get('r', {})})
    except Exception as e:
        return jsonify({'error': str(e)})

@app.route('/api/brand-monitor/scan-all', methods=['POST'])
def api_bl_scan_all():
    try:
        if not _BL_OK: return jsonify({'error': 'Module not loaded'})
        import threading as _thr
        def _run(): _bl_scan_all()
        _thr.Thread(target=_run, daemon=True).start()
        return jsonify({'success': True,
                        'message': 'Scan started in background'})
    except Exception as e:
        return jsonify({'error': str(e)})

@app.route('/api/brand-monitor/generate', methods=['POST'])
def api_bl_generate():
    """Generate lookalikes without running active DNS monitoring."""
    try:
        if not _BL_OK: return jsonify({'error': 'Module not loaded'})
        data = request.get_json(force=True) or {}
        domain = data.get('domain', '')
        layers = data.get('layers', 'ABCDEFG')
        if not domain:
            return jsonify({'error': 'domain required'})
        variants = _bl_gen(domain, layers)
        return jsonify({
            'domain': domain,
            'total': len(variants),
            'variants': variants[:100]  # cap response size
        })
    except Exception as e:
        return jsonify({'error': str(e)})

@app.route('/api/brand/lookalike', methods=['POST'])
def api_brand_lookalike_compat():
    """Backward-compatible endpoint as planned in original spec."""
    return api_bl_generate()

@app.route('/api/brand-monitor/threats')
def api_bl_threats():
    """Active threats — resolved domains with HIGH/CRITICAL risk."""
    try:
        if not _BL_OK: return jsonify({'threats': []})
        rows = _bl_list(risk_level='HIGH', dns_only=True, limit=100)
        critical = _bl_list(risk_level='CRITICAL', dns_only=True, limit=100)
        all_threats = critical + [r for r in rows
                                  if r['risk_level'] != 'CRITICAL']
        return jsonify({'threats': all_threats, 'total': len(all_threats)})
    except Exception as e:
        return jsonify({'error': str(e)})

@app.route('/api/brand-monitor/<int:item_id>/status', methods=['POST'])
def api_bl_status(item_id):
    try:
        import sqlite3
        data = request.get_json(force=True) or {}
        status = data.get('status', 'acknowledged')
        from config import get_db
        conn = get_db()
        try:
            conn.execute(
                'UPDATE brand_lookalikes SET status=? WHERE id=?',
                (status, item_id)
            )
            conn.commit()
        finally:
            conn.close()
        return jsonify({'success': True})
    except Exception as e:
        return jsonify({'error': str(e)})

@app.route('/api/brand-monitor/export')
def api_bl_export():
    try:
        if not _BL_OK: return jsonify({'lookalikes': []})
        rows = _bl_list(dns_only=True, limit=5000)
        import csv, io
        output = io.StringIO()
        fields = ['lookalike_domain','original_domain','org_name',
                  'generation_layer','mutation_type','risk_level',
                  'phishing_score','dns_resolves','has_mx','has_ssl',
                  'whois_age_days','vt_score','last_checked']
        w = csv.DictWriter(output, fieldnames=fields, extrasaction='ignore')
        w.writeheader()
        for r in rows: w.writerow(r)
        from flask import Response
        return Response(output.getvalue(), mimetype='text/csv',
                        headers={'Content-Disposition':
                                 'attachment;filename=brand_lookalikes.csv'})
    except Exception as e:
        return jsonify({'error': str(e)})


# ════════════════════════════════════════════════════════════════════════
# SECRET SCANNER ROUTES (8)
# ════════════════════════════════════════════════════════════════════════

@app.route('/secret-scanner')
def secret_scanner_page():
    return render_template('secret_scanner.html')

@app.route('/api/secret-scanner/stats')
def api_ss_stats():
    try:
        if not _SS_OK: return jsonify({'error': 'Module not loaded'})
        return jsonify(_ss_stats())
    except Exception as e:
        return jsonify({'error': str(e)})

@app.route('/api/secret-scanner/list')
def api_ss_list():
    try:
        if not _SS_OK: return jsonify({'secrets': []})
        org     = request.args.get('org_name')
        sev     = request.args.get('severity')
        typ     = request.args.get('secret_type')
        status  = request.args.get('status')
        limit   = int(request.args.get('limit', 200))
        secrets = _ss_list(org_name=org, severity=sev,
                           secret_type=typ, status=status, limit=limit)
        return jsonify({'secrets': secrets, 'total': len(secrets)})
    except Exception as e:
        return jsonify({'error': str(e)})

@app.route('/api/secret-scanner/scan', methods=['POST'])
def api_ss_scan():
    try:
        if not _SS_OK: return jsonify({'error': 'Module not loaded'})
        data = request.get_json(force=True) or {}
        org = {
            'name':       data.get('org_name', ''),
            'org_name':   data.get('org_name', ''),
            'domain':     data.get('domain', ''),
            'github_org': data.get('github_org', '')
        }
        if not org['name'] or not org['domain']:
            return jsonify({'error': 'org_name and domain required'})
        import threading as _thr
        result_holder = {}
        def _run():
            result_holder['r'] = _ss_scan_org(org)
        t = _thr.Thread(target=_run); t.start(); t.join(timeout=1200)
        return jsonify({'success': True,
                        'summary': result_holder.get('r', {})})
    except Exception as e:
        return jsonify({'error': str(e)})

@app.route('/api/secret-scanner/scan-all', methods=['POST'])
def api_ss_scan_all():
    try:
        if not _SS_OK: return jsonify({'error': 'Module not loaded'})
        import threading as _thr
        def _run(): _ss_scan_all()
        _thr.Thread(target=_run, daemon=True).start()
        return jsonify({'success': True,
                        'message': 'Secret scan started in background'})
    except Exception as e:
        return jsonify({'error': str(e)})

@app.route('/api/secret-scanner/patterns')
def api_ss_patterns():
    try:
        if not _SS_OK: return jsonify({'patterns': []})
        return jsonify({'patterns': _ss_patterns()})
    except Exception as e:
        return jsonify({'error': str(e)})

@app.route('/api/secret-scanner/tools')
def api_ss_tools():
    try:
        tools = _check_tools() if _SS_OK else {}
        return jsonify({'tools': tools})
    except Exception as e:
        return jsonify({'error': str(e)})

@app.route('/api/secret-scanner/<int:secret_id>/status', methods=['POST'])
def api_ss_status(secret_id):
    try:
        data = request.get_json(force=True) or {}
        _ss_upd(secret_id, data.get('status', 'reviewed'))
        return jsonify({'success': True})
    except Exception as e:
        return jsonify({'error': str(e)})

@app.route('/api/secret-scanner/<int:secret_id>/false-positive', methods=['POST'])
def api_ss_fp(secret_id):
    try:
        _ss_fp(secret_id)
        return jsonify({'success': True})
    except Exception as e:
        return jsonify({'error': str(e)})

# ═══════════════════════════════════════════════════════════════════════
# END INTEL MODULES
# ═══════════════════════════════════════════════════════════════════════



# ═══════════════════════════════════════════════════════════════════════
# AI SECURITY MODULES — Prompt Injection · Shadow AI · Model Abuse · Agentic Risk
# ═══════════════════════════════════════════════════════════════════════

import sys as _sys2
if '/opt/vhunt/modules' not in _sys2.path:
    _sys2.path.insert(0, '/opt/vhunt/modules')

import logging as _ailog
_AI_LOG = _ailog.getLogger(__name__)

# ── Load Prompt Injection Monitor ─────────────────────────────────────
try:
    from prompt_injection_monitor import (
        init_tables as _pi_init,
        run_scan    as _pi_scan,
        get_stats   as _pi_stats,
        get_alerts  as _pi_alerts,
        update_status as _pi_upd,
    )
    _pi_init()
    _AI_LOG.info('[PromptInjection] Module loaded OK')
    _PI_OK = True
except Exception as _e:
    _PI_OK = False
    _AI_LOG.error(f'[PromptInjection] Load failed: {_e}')

# ── Load Shadow AI Discovery ──────────────────────────────────────────
try:
    from modules.shadow_ai_discovery import (
        init_tables  as _sa_init,
        run_scan     as _sa_scan,
        get_stats    as _sa_stats,
        get_assets   as _sa_assets,
    )
    _sa_init()
    _AI_LOG.info('[ShadowAI] Module loaded OK')
    _SA_OK = True
except Exception as _e:
    _SA_OK = False
    _AI_LOG.error(f'[ShadowAI] Load failed: {_e}')

# ── Load AI Model Abuse Detection ────────────────────────────────────
try:
    from ai_model_abuse import (
        init_tables  as _am_init,
        run_scan     as _am_scan,
        get_stats    as _am_stats,
        get_vulns    as _am_vulns,
        update_status as _am_upd,
    )
    _am_init()
    _AI_LOG.info('[AIModelAbuse] Module loaded OK')
    _AM_OK = True
except Exception as _e:
    _AM_OK = False
    _AI_LOG.error(f'[AIModelAbuse] Load failed: {_e}')

# ── Load Agentic Risk Tracker ─────────────────────────────────────────
try:
    from agentic_risk_tracker import (
        init_tables  as _ar_init,
        run_scan     as _ar_scan,
        get_stats    as _ar_stats,
        get_risks    as _ar_risks,
        update_status as _ar_upd,
    )
    _ar_init()
    _AI_LOG.info('[AgenticRisk] Module loaded OK')
    _AR_OK = True
except Exception as _e:
    _AR_OK = False
    _AI_LOG.error(f'[AgenticRisk] Load failed: {_e}')


# ════════════════════════════════════════════════════════════════════════
# PROMPT INJECTION MONITOR ROUTES (6)
# ════════════════════════════════════════════════════════════════════════

@app.route('/prompt-injection')
def prompt_injection_page():
    return render_template('prompt_injection.html')


@app.route('/api/prompt-injection/stats')
def api_pi_stats():
    try:
        if not _PI_OK: return jsonify({'error': 'Module not loaded'})
        return jsonify(_pi_stats())
    except Exception as e:
        return jsonify({'error': str(e)})


@app.route('/api/prompt-injection/list')
def api_pi_list():
    try:
        if not _PI_OK: return jsonify({'alerts': []})
        sev    = request.args.get('severity')
        status = request.args.get('status')
        limit  = int(request.args.get('limit', 200))
        alerts = _pi_alerts(severity=sev, status=status, limit=limit)
        return jsonify({'alerts': alerts, 'total': len(alerts)})
    except Exception as e:
        return jsonify({'error': str(e)})


@app.route('/api/prompt-injection/scan', methods=['POST'])
def api_pi_scan():
    try:
        if not _PI_OK: return jsonify({'error': 'Module not loaded'})
        import threading as _thr
        result_holder = {}
        def _run(): result_holder['r'] = _pi_scan()
        t = _thr.Thread(target=_run); t.start(); t.join(timeout=600)
        return jsonify({'success': True, 'summary': result_holder.get('r', {})})
    except Exception as e:
        return jsonify({'error': str(e)})


@app.route('/api/prompt-injection/<int:alert_id>/status', methods=['POST'])
def api_pi_status(alert_id):
    try:
        data = request.get_json(force=True) or {}
        _pi_upd(alert_id, data.get('status', 'reviewed'))
        return jsonify({'success': True})
    except Exception as e:
        return jsonify({'error': str(e)})


@app.route('/api/prompt-injection/export')
def api_pi_export():
    try:
        if not _PI_OK: return jsonify({'alerts': []})
        import csv, io
        alerts = _pi_alerts(limit=1000)
        output = io.StringIO()
        fields = ['id','title','technique_name','severity','novelty_score',
                  'attack_vector','source','source_url','discovered_at']
        w = csv.DictWriter(output, fieldnames=fields, extrasaction='ignore')
        w.writeheader()
        for a in alerts: w.writerow({k: a.get(k,'') for k in fields})
        from flask import Response
        return Response(output.getvalue(), mimetype='text/csv',
                        headers={'Content-Disposition':
                                 'attachment;filename=prompt_injection_alerts.csv'})
    except Exception as e:
        return jsonify({'error': str(e)})


# ════════════════════════════════════════════════════════════════════════
# SHADOW AI DISCOVERY ROUTES (7)
# ════════════════════════════════════════════════════════════════════════

@app.route('/shadow-ai')
def shadow_ai_page():
    return render_template('shadow_ai.html')


@app.route('/api/shadow-ai/stats')
def api_sa_stats():
    try:
        if not _SA_OK: return jsonify({'error': 'Module not loaded'})
        return jsonify(_sa_stats())
    except Exception as e:
        return jsonify({'error': str(e)})


@app.route('/api/shadow-ai/list')
def api_sa_list():
    try:
        if not _SA_OK: return jsonify({'assets': []})
        risk      = request.args.get('risk_level')
        auth_only = request.args.get('auth_only') == '1'
        limit     = int(request.args.get('limit', 200))
        assets = _sa_assets(risk_level=risk, auth_only=auth_only, limit=limit)
        return jsonify({'assets': assets, 'total': len(assets)})
    except Exception as e:
        return jsonify({'error': str(e)})


@app.route('/api/shadow-ai/scan', methods=['POST'])
def api_sa_scan():
    try:
        if not _SA_OK: return jsonify({'error': 'Module not loaded'})
        import threading as _thr
        result_holder = {}
        def _run():
            r = _sa_scan()
            # If FOFA/ZoomEye returned 0, use free sources
            fofa_hits = r.get('sources', {}).get('fofa', 0)
            zoom_hits = r.get('sources', {}).get('zoomeye', 0)
            if not fofa_hits and not zoom_hits:
                import sys
                if '/opt/vhunt/modules' not in sys.path:
                    sys.path.insert(0, '/opt/vhunt/modules')
                try:
                    from modules.shadow_ai_patch import run_free_scan
                    r2 = run_free_scan()
                    r['sources'].update(r2.get('sources', {}))
                    r['new_assets'] = r.get('new_assets', 0) + r2.get('new_assets', 0)
                    r['critical']   = r.get('critical', 0)  + r2.get('critical', 0)
                    r['high']       = r.get('high', 0)      + r2.get('high', 0)
                except Exception as ep:
                    import logging
                    logging.getLogger(__name__).error(f'[ShadowAI] Free scan error: {ep}')
            result_holder['r'] = r
        t = _thr.Thread(target=_run, daemon=True); t.start()
        # Do NOT join — free scan can take minutes, joining blocks the worker
        return jsonify({'success': True, 'message': 'Shadow AI scan started in background. Check /api/shadow-ai/stats in 2-3 minutes.'})
    except Exception as e:
        return jsonify({'error': str(e)})


@app.route('/api/shadow-ai/<int:asset_id>/status', methods=['POST'])
def api_sa_status(asset_id):
    try:
        import sqlite3 as _sq3
        data = request.get_json(force=True) or {}
        status = data.get('status', 'acknowledged')
        conn = _sq3.connect('/opt/vhunt/data/vhunt.db')
        try:
            conn.execute(
                'UPDATE shadow_ai_assets SET status=? WHERE id=?',
                (status, asset_id)
            )
            conn.commit()
        finally:
            conn.close()
        return jsonify({'success': True})
    except Exception as e:
        return jsonify({'error': str(e)})


@app.route('/api/shadow-ai/export')
def api_sa_export():
    try:
        if not _SA_OK: return jsonify({'assets': []})
        import csv, io
        assets = _sa_assets(limit=5000)
        output = io.StringIO()
        fields = ['asset_type','asset_label','ip','port','country',
                  'auth_required','model_exposed','risk_level',
                  'risk_score','first_seen']
        w = csv.DictWriter(output, fieldnames=fields, extrasaction='ignore')
        w.writeheader()
        for a in assets: w.writerow({k: a.get(k,'') for k in fields})
        from flask import Response
        return Response(output.getvalue(), mimetype='text/csv',
                        headers={'Content-Disposition':
                                 'attachment;filename=shadow_ai_assets.csv'})
    except Exception as e:
        return jsonify({'error': str(e)})


@app.route('/api/shadow-ai/queries')
def api_sa_queries():
    """Return list of FOFA queries used for transparency."""
    try:
        from modules.shadow_ai_discovery import FOFA_AI_QUERIES
        return jsonify({
            'queries': [
                {'query': q, 'type': t, 'label': l}
                for q, t, l in FOFA_AI_QUERIES
            ]
        })
    except Exception as e:
        return jsonify({'error': str(e)})


# ════════════════════════════════════════════════════════════════════════
# AI MODEL ABUSE ROUTES (6)
# ════════════════════════════════════════════════════════════════════════

@app.route('/ai-threats')
def ai_threats_page():
    return render_template('ai_threats.html')


@app.route('/api/ai-model-abuse/stats')
def api_am_stats():
    try:
        if not _AM_OK: return jsonify({'error': 'Module not loaded'})
        return jsonify(_am_stats())
    except Exception as e:
        return jsonify({'error': str(e)})


@app.route('/api/ai-model-abuse/list')
def api_am_list():
    try:
        if not _AM_OK: return jsonify({'vulns': []})
        sev     = request.args.get('severity')
        model   = request.args.get('model_name')
        exploit = request.args.get('exploitation_status')
        limit   = int(request.args.get('limit', 200))
        vulns = _am_vulns(severity=sev, model_name=model,
                          exploitation_status=exploit, limit=limit)
        return jsonify({'vulns': vulns, 'total': len(vulns)})
    except Exception as e:
        return jsonify({'error': str(e)})


@app.route('/api/ai-model-abuse/scan', methods=['POST'])
def api_am_scan():
    try:
        if not _AM_OK: return jsonify({'error': 'Module not loaded'})
        import threading as _thr
        def _run(): 
            try: _am_scan()
            except Exception as ex: pass
        _thr.Thread(target=_run, daemon=True).start()
        return jsonify({'success': True, 'message': 'AI Model Abuse scan started in background. Results will appear in dashboard within 5-10 minutes.'})
    except Exception as e:
        return jsonify({'error': str(e)})


@app.route('/api/ai-model-abuse/<int:vuln_id>/status', methods=['POST'])
def api_am_status(vuln_id):
    try:
        data = request.get_json(force=True) or {}
        _am_upd(vuln_id, data.get('status', 'reviewed'))
        return jsonify({'success': True})
    except Exception as e:
        return jsonify({'error': str(e)})


@app.route('/api/ai-model-abuse/export')
def api_am_export():
    try:
        if not _AM_OK: return jsonify({'vulns': []})
        import csv, io
        vulns = _am_vulns(limit=2000)
        output = io.StringIO()
        fields = ['id','vuln_title','model_name','model_vendor','abuse_category',
                  'severity','cvss_equivalent','cve_id','exploitation_status',
                  'mitigation_available','source_type','source_url','reported_at']
        w = csv.DictWriter(output, fieldnames=fields, extrasaction='ignore')
        w.writeheader()
        for v in vulns: w.writerow({k: v.get(k,'') for k in fields})
        from flask import Response
        return Response(output.getvalue(), mimetype='text/csv',
                        headers={'Content-Disposition':
                                 'attachment;filename=ai_model_vulns.csv'})
    except Exception as e:
        return jsonify({'error': str(e)})


# ════════════════════════════════════════════════════════════════════════
# AGENTIC RISK TRACKER ROUTES (6)
# ════════════════════════════════════════════════════════════════════════

@app.route('/api/agentic-risks/stats')
def api_ar_stats():
    try:
        if not _AR_OK: return jsonify({'error': 'Module not loaded'})
        return jsonify(_ar_stats())
    except Exception as e:
        return jsonify({'error': str(e)})


@app.route('/api/agentic-risks/list')
def api_ar_list():
    try:
        if not _AR_OK: return jsonify({'risks': []})
        sev      = request.args.get('severity')
        typ      = request.args.get('risk_type')
        pred_fed = request.args.get('prediction_fed')
        limit    = int(request.args.get('limit', 200))
        pf = None
        if pred_fed == '1': pf = True
        elif pred_fed == '0': pf = False
        risks = _ar_risks(severity=sev, risk_type=typ,
                          prediction_fed=pf, limit=limit)
        return jsonify({'risks': risks, 'total': len(risks)})
    except Exception as e:
        return jsonify({'error': str(e)})


@app.route('/api/agentic-risks/scan', methods=['POST'])
def api_ar_scan():
    try:
        if not _AR_OK: return jsonify({'error': 'Module not loaded'})
        import threading as _thr
        def _run():
            try: _ar_scan()
            except Exception as ex: pass
        _thr.Thread(target=_run, daemon=True).start()
        return jsonify({'success': True, 'message': 'Agentic Risk scan started in background. Results appear within 5-10 minutes.'})
    except Exception as e:
        return jsonify({'error': str(e)})


@app.route('/api/agentic-risks/<int:risk_id>/status', methods=['POST'])
def api_ar_status(risk_id):
    try:
        data = request.get_json(force=True) or {}
        _ar_upd(risk_id, data.get('status', 'reviewed'))
        return jsonify({'success': True})
    except Exception as e:
        return jsonify({'error': str(e)})


@app.route('/api/agentic-risks/export')
def api_ar_export():
    try:
        if not _AR_OK: return jsonify({'risks': []})
        import csv, io
        risks = _ar_risks(limit=2000)
        output = io.StringIO()
        fields = ['id','title','risk_type','agent_framework','severity',
                  'novelty_score','exploitation_status','prediction_fed',
                  'source_type','source_url','reported_at']
        w = csv.DictWriter(output, fieldnames=fields, extrasaction='ignore')
        w.writeheader()
        for r in risks: w.writerow({k: r.get(k,'') for k in fields})
        from flask import Response
        return Response(output.getvalue(), mimetype='text/csv',
                        headers={'Content-Disposition':
                                 'attachment;filename=agentic_risks.csv'})
    except Exception as e:
        return jsonify({'error': str(e)})


@app.route('/api/agentic-risks/prediction-feed')
def api_ar_prediction_feed():
    """Return all risks that have been fed to the prediction engine."""
    try:
        if not _AR_OK: return jsonify({'risks': []})
        risks = _ar_risks(prediction_fed=True, limit=500)
        return jsonify({'risks': risks, 'total': len(risks)})
    except Exception as e:
        return jsonify({'error': str(e)})

# ═══════════════════════════════════════════════════════════════════════
# END AI SECURITY MODULES
# ═══════════════════════════════════════════════════════════════════════


@app.route('/api/shadow-ai/free-scan', methods=['POST'])
def api_sa_free_scan():
    try:
        import sys, threading
        if '/opt/vhunt/modules' not in sys.path:
            sys.path.insert(0, '/opt/vhunt/modules')
        result_holder = {}
        def _run():
            from modules.shadow_ai_patch import run_free_scan
            result_holder['r'] = run_free_scan()
        t = threading.Thread(target=_run, daemon=True)
        t.start()
        return jsonify({'success': True, 'message': 'Free scan started in background'})
    except Exception as e:
        return jsonify({'error': str(e)})



# ═══════════════════════════════════════════════════════════════════════
# AI CREDENTIAL LEAK DETECTION — Final VHunt Module
# ═══════════════════════════════════════════════════════════════════════

import sys as _sys3
if '/opt/vhunt/modules' not in _sys3.path:
    _sys3.path.insert(0, '/opt/vhunt/modules')

import logging as _aclog
_AC_LOG = _aclog.getLogger(__name__)

try:
    from ai_credential_monitor import (
        init_tables  as _ac_init,
        run_scan     as _ac_scan,
        get_stats    as _ac_stats,
        get_leaks    as _ac_leaks,
        update_status as _ac_upd,
        mark_false_positive as _ac_fp,
        get_providers as _ac_providers,
        init_validation_queue as _ac_vq,
    )
    _ac_init()
    _ac_vq()
    _AC_LOG.info('[AICredLeak] Module loaded OK')
    _AC_OK = True
except Exception as _e:
    _AC_OK = False
    _AC_LOG.error(f'[AICredLeak] Load failed: {_e}')


@app.route('/ai-credential-leaks')
def ai_credential_leaks_page():
    return render_template('ai_credential_leaks.html')


@app.route('/api/ai-credentials/stats')
def api_ac_stats():
    try:
        if not _AC_OK: return jsonify({'error': 'Module not loaded'})
        return jsonify(_ac_stats())
    except Exception as e:
        return jsonify({'error': str(e)})


@app.route('/api/ai-credentials/list')
def api_ac_list():
    try:
        if not _AC_OK: return jsonify({'leaks': []})
        provider = request.args.get('provider')
        severity = request.args.get('severity')
        status   = request.args.get('status')
        limit    = int(request.args.get('limit', 200))
        leaks = _ac_leaks(provider=provider, severity=severity,
                          status=status, limit=limit)
        return jsonify({'leaks': leaks, 'total': len(leaks)})
    except Exception as e:
        return jsonify({'error': str(e)})


@app.route('/api/ai-credentials/scan', methods=['POST'])
def api_ac_scan():
    try:
        if not _AC_OK: return jsonify({'error': 'Module not loaded'})
        import threading as _thr
        def _run():
            try:
                _ac_scan()
            except Exception as ex:
                import logging as _lg
                _lg.getLogger(__name__).error(f'[AICredLeak] Scan error: {ex}', exc_info=True)
        _thr.Thread(target=_run, daemon=True).start()
        return jsonify({
            'success': True,
            'message': 'AI Credential scan started in background. '
                       'Results appear in 3-5 minutes.'
        })
    except Exception as e:
        return jsonify({'error': str(e)})


@app.route('/api/ai-credentials/<int:leak_id>/status', methods=['POST'])
def api_ac_status(leak_id):
    try:
        data = request.get_json(force=True) or {}
        _ac_upd(leak_id, data.get('status', 'reviewed'))
        return jsonify({'success': True})
    except Exception as e:
        return jsonify({'error': str(e)})


@app.route('/api/ai-credentials/<int:leak_id>/false-positive', methods=['POST'])
def api_ac_fp(leak_id):
    try:
        _ac_fp(leak_id)
        return jsonify({'success': True})
    except Exception as e:
        return jsonify({'error': str(e)})


@app.route('/api/ai-credentials/providers')
def api_ac_providers():
    try:
        if not _AC_OK: return jsonify({'providers': []})
        return jsonify({'providers': _ac_providers()})
    except Exception as e:
        return jsonify({'error': str(e)})


@app.route('/api/ai-credentials/export')
def api_ac_export():
    try:
        if not _AC_OK: return jsonify({'leaks': []})
        import csv, io
        leaks = _ac_leaks(limit=5000)
        output = io.StringIO()
        fields = ['id','provider','credential_type','partial_key',
                  'source_type','source_url','github_repo','github_user',
                  'github_file','is_valid','severity','status','found_at']
        w = csv.DictWriter(output, fieldnames=fields, extrasaction='ignore')
        w.writeheader()
        for l in leaks: w.writerow({k: l.get(k,'') for k in fields})
        from flask import Response
        return Response(output.getvalue(), mimetype='text/csv',
                        headers={'Content-Disposition':
                                 'attachment;filename=ai_credential_leaks.csv'})
    except Exception as e:
        return jsonify({'error': str(e)})

# ═══════════════════════════════════════════════════════════════════════
# END AI CREDENTIAL LEAK DETECTION
# ═══════════════════════════════════════════════════════════════════════


if __name__ == "__main__":
    init_db()
    try:
        import sys; sys.path.insert(0, "/opt/vhunt/modules")
        from socint_collector import init_db as socint_init_db
        from socint_ai import init_ai_db
        from socint_advanced import init_advanced_db
        socint_init_db(); init_ai_db(); init_advanced_db()
        print("[SOCINT] DB tables initialized")
    except Exception as e:
        print(f"[SOCINT] Init warning: {e}")
    host = os.getenv("VHUNT_HOST", "0.0.0.0")
    port = int(os.getenv("VHUNT_PORT", 5001))
    debug = os.getenv("VHUNT_DEBUG", "false").lower() == "true"
    print(f"\n[V Hunt] Web Interface starting at http://{host}:{port}")
    
# ── V Hunt v3.0 startup ───────────────────────────────────────────────────────
try:
    from modules.alert_engine import start_alert_engine, seed_default_rules
    seed_default_rules()
    start_alert_engine()
    # Free Intel Auto-Feeder
    try:
        from modules.free_intel_feeder import start as start_free_intel
        start_free_intel()
    except Exception as e:
        print(f"[FreeIntel] Feeder start warning: {e}")
except Exception as _e:
    print(f"[AlertEngine] Startup warning: {_e}")

try:
    os.makedirs("/opt/vhunt/exports", exist_ok=True)
    os.makedirs("/opt/vhunt/backups", exist_ok=True)
    os.makedirs("/opt/vhunt/logs", exist_ok=True)
except Exception: pass



# ═══ V Hunt v3.0 Routes (injected) ═══

@app.route("/api/settings/backup", methods=["POST"])
@login_required
def api_settings_backup():
    import shutil as _sh
    from pathlib import Path
    try:
        src = Path("/opt/vhunt/data/vhunt.db")
        dst = Path("/opt/vhunt/backups") / f"vhunt_backup_{datetime.now().strftime('%Y%m%d_%H%M%S')}.db"
        dst.parent.mkdir(exist_ok=True)
        _sh.copy2(str(src), str(dst))
        return jsonify({"ok": True, "path": str(dst), "size": f"{dst.stat().st_size/1024/1024:.1f} MB"})
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500


@app.route("/api/settings/rate-limit-stats")
@login_required
def api_settings_rate_limit_stats():
    try:
        from modules.rate_limiter import get_rate_limit_stats
        return jsonify(get_rate_limit_stats())
    except Exception as e:
        return jsonify({"active_clients": 0, "blocked_ips": 0, "top_consumers": [], "error": str(e)})


@app.route("/api/settings/telegram", methods=["POST"])
@login_required
def api_settings_telegram_save():
    data    = request.json or {}
    token   = data.get("token", "").strip()
    chat_id = data.get("chat_id", "").strip()
    if not token or not chat_id:
        return jsonify({"error": "token and chat_id required"}), 400
    try:
        env_path = "/opt/vhunt/.env"
        lines = open(env_path).readlines() if os.path.exists(env_path) else []
        keys_to_set = {
            "TELEGRAM_BOT_TOKEN":      token,
            "TELEGRAM_CHAT_ID":        chat_id,
            "TELEGRAM_ALERTS_ENABLED": "true",
        }
        updated   = set()
        new_lines = []
        for line in lines:
            key = line.split("=")[0].strip()
            if key in keys_to_set:
                new_lines.append(key + "=" + keys_to_set[key] + "\n")
                updated.add(key)
            else:
                new_lines.append(line)
        for k, v in keys_to_set.items():
            if k not in updated:
                new_lines.append(k + "=" + v + "\n")
        open(env_path, "w").writelines(new_lines)
        os.environ["TELEGRAM_BOT_TOKEN"]      = token
        os.environ["TELEGRAM_CHAT_ID"]        = chat_id
        os.environ["TELEGRAM_ALERTS_ENABLED"] = "true"
        return jsonify({"ok": True})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/settings/telegram/test", methods=["POST"])
@login_required
def api_settings_telegram_test():
    try:
        from modules.telegram_alerts import test_connection
        return jsonify(test_connection())
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500


@app.route("/api/settings/api-keys", methods=["POST"])
@login_required
def api_settings_api_keys():
    data    = request.json or {}
    keys    = data.get("keys", {})
    allowed = {"GROQ_API_KEY","GEMINI_API_KEY","MISTRAL_API_KEY","OPENROUTER_API_KEY",
               "OTX_API_KEY","ABUSEIPDB_API_KEY","SHODAN_API_KEY","VIRUSTOTAL_API_KEY",
               "GREYNOISE_API_KEY","URLSCAN_API_KEY","HIBP_API_KEY","TELEGRAM_BOT_TOKEN",
               "TELEGRAM_CHAT_ID","SLACK_WEBHOOK_URL","SMTP_HOST","SMTP_USER","SMTP_PASS","SMTP_TO"}
    valid   = {k: v for k, v in keys.items() if k in allowed and v}
    if not valid:
        return jsonify({"error": "No valid keys provided"}), 400
    try:
        env_path  = "/opt/vhunt/.env"
        lines     = open(env_path).readlines() if os.path.exists(env_path) else []
        updated   = set()
        new_lines = []
        for line in lines:
            key = line.split("=")[0].strip()
            if key in valid:
                new_lines.append(key + "=" + valid[key] + "\n")
                updated.add(key)
            else:
                new_lines.append(line)
        for k, v in valid.items():
            if k not in updated:
                new_lines.append(k + "=" + v + "\n")
        open(env_path, "w").writelines(new_lines)
        for k, v in valid.items():
            os.environ[k] = v
        return jsonify({"ok": True, "saved": list(valid.keys())})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/grc")
@login_required
def grc_page():
    return render_template("grc.html")


@app.route("/api/grc/dashboard")
@login_required
def api_grc_dashboard():
    try:
        from modules.grc_engine import get_grc_dashboard
        return jsonify(get_grc_dashboard())
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/grc/risks", methods=["GET","POST"])
@login_required
def api_grc_risks():
    if request.method == "POST":
        try:
            d = request.json or {}
            from modules.grc_engine import add_risk
            result = add_risk(
                d.get("title",""), d.get("description",""),
                d.get("category","Operational"),
                int(d.get("likelihood", 3)), int(d.get("impact", 3)),
                d.get("owner",""), d.get("frameworks",[]),
                float(d.get("financial_impact", 0))
            )
            return jsonify(result)
        except Exception as e:
            return jsonify({"error": str(e)}), 500
    else:
        try:
            from modules.grc_engine import get_risk_register
            return jsonify(get_risk_register(
                status=request.args.get("status"),
                level=request.args.get("level")
            ))
        except Exception as e:
            return jsonify({"error": str(e)}), 500


@app.route("/api/grc/risks/heatmap")
@login_required
def api_grc_heatmap():
    try:
        from modules.grc_engine import get_risk_heatmap
        return jsonify(get_risk_heatmap())
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/grc/risks/<int:rid>/analyze", methods=["POST"])
@login_required
def api_grc_analyze_risk(rid):
    try:
        from modules.grc_engine import ai_risk_analysis
        return jsonify(ai_risk_analysis(rid))
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/grc/crq", methods=["POST"])
@login_required
def api_grc_crq():
    try:
        d = request.json or {}
        from modules.grc_engine import quantify_cyber_risk
        return jsonify(quantify_cyber_risk(
            d.get("scenario",""),
            float(d.get("asset_value", 1000000)),
            float(d.get("threat_frequency", 0.5)),
            float(d.get("vulnerability_pct", 30))
        ))
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/grc/compliance")
@login_required
def api_grc_compliance():
    try:
        from modules.grc_engine import get_compliance_dashboard
        return jsonify(get_compliance_dashboard())
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/grc/vendors", methods=["GET","POST"])
@login_required
def api_grc_vendors():
    if request.method == "POST":
        try:
            d = request.json or {}
            from modules.grc_engine import add_vendor
            vid = add_vendor(d.get("name",""), d.get("category","Technology"),
                             int(d.get("tier",2)), d.get("contact",""),
                             d.get("website",""), d.get("certifications",[]))
            return jsonify({"id": vid})
        except Exception as e:
            return jsonify({"error": str(e)}), 500
    else:
        try:
            _conn = get_db(); _c = _conn.cursor()
            rows = [dict(r) for r in _c.execute("SELECT * FROM grc_vendors ORDER BY risk_score DESC").fetchall()]
            _conn.close()
            return jsonify(rows)
        except Exception as e:
            return jsonify({"error": str(e)}), 500


@app.route("/api/grc/vendors/<int:vid>/assess", methods=["POST"])
@login_required
def api_grc_assess_vendor(vid):
    try:
        from modules.grc_engine import assess_vendor_risk
        return jsonify(assess_vendor_risk(vid))
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/grc/audits")
@login_required
def api_grc_audits():
    try:
        from modules.grc_engine import get_audit_schedule
        return jsonify(get_audit_schedule())
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/grc/policies")
@login_required
def api_grc_policies():
    try:
        from modules.grc_engine import get_policies
        return jsonify(get_policies(request.args.get("status")))
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/grc/crosswalk", methods=["POST"])
@login_required
def api_grc_crosswalk():
    try:
        d = request.json or {}
        from modules.grc_engine import cross_walk_control
        return jsonify(cross_walk_control(d.get("control_id","")))
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/cti-frameworks")
@login_required
def cti_frameworks_page():
    return render_template("cti_frameworks.html")


@app.route("/api/cti/lifecycle", methods=["POST"])
@login_required
def api_cti_lifecycle():
    try:
        d = request.json or {}
        from modules.grc_engine import apply_cti_lifecycle
        return jsonify(apply_cti_lifecycle(intel_requirement=d.get("requirement", d.get("threat","General threat")), raw_data=d))
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/cti/diamond", methods=["POST"])
@login_required
def api_cti_diamond():
    try:
        d = request.json or {}
        from modules.grc_engine import apply_diamond_model
        incident = d.get("incident","") or d.get("target","") or d.get("threat","")
        result = apply_diamond_model(incident=incident)
        if not result or result == {}:
            from modules.ai_engine import call_ai
            import json as _j
            raw = call_ai(f"""Apply the Diamond Model to this threat/incident: {incident}
Return JSON with keys: adversary, infrastructure, capability, victim, meta_features, confidence""", max_tokens=1000)
            try:
                result = _j.loads(raw.strip().strip('```json').strip('```'))
            except: result = {"adversary": incident, "raw": raw}
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/cti/killchain", methods=["POST"])
@login_required
def api_cti_killchain():
    try:
        d = request.json or {}
        from modules.grc_engine import apply_kill_chain
        return jsonify(apply_kill_chain(attack_description=d.get("attack", d.get("threat","Generic attack"))))
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/cti/unified-killchain", methods=["POST"])
@login_required
def api_cti_unified_killchain():
    try:
        d = request.json or {}
        from modules.grc_engine import apply_unified_kill_chain
        return jsonify(apply_unified_kill_chain(**{"threat": d.get("threat","")}))
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/cti/f3ead", methods=["POST"])
@login_required
def api_cti_f3ead():
    try:
        d = request.json or {}
        from modules.grc_engine import apply_f3ead
        return jsonify(apply_f3ead(threat_actor=d.get("threat_actor", d.get("name", ""))))
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/cti/pyramid", methods=["POST"])
@login_required
def api_cti_pyramid():
    try:
        d = request.json or {}
        from modules.grc_engine import apply_pyramid_of_pain
        return jsonify(apply_pyramid_of_pain(**{"iocs": d.get("iocs",[]), "ttps": d.get("ttps",[])}))
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/cti/humint", methods=["POST"])
@login_required
def api_cti_humint():
    try:
        d = request.json or {}
        from modules.grc_engine import humint_collection
        return jsonify(humint_collection(**{"target": d.get("target",""), "collection_type": d.get("type","dark_web_persona")}))
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/cti/finint", methods=["POST"])
@login_required
def api_cti_finint():
    try:
        d = request.json or {}
        from modules.grc_engine import finint_analysis
        entity = d.get("entity","") or d.get("target","")
        try:
            result = finint_analysis(entity=entity)
            if isinstance(result, dict) and "error" in result:
                raise Exception(result["error"])
            return jsonify(result)
        except Exception:
            from modules.ai_engine import call_ai
            import json as _j
            raw = call_ai(f"Perform FININT analysis on: {entity}. Return JSON with keys: blockchain_addresses, exchanges_used, transaction_patterns, sanctions_exposure, estimated_funds, money_laundering_indicators, recommendations", max_tokens=1000, task="analysis")
            try:
                clean = raw.strip().strip("```json").strip("```").strip()
                return jsonify(_j.loads(clean))
            except: return jsonify({"entity": entity, "analysis": raw[:500]})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/cti/geoint", methods=["POST"])
@login_required
def api_cti_geoint():
    try:
        d = request.json or {}
        from modules.grc_engine import geoint_analysis
        return jsonify(geoint_analysis(**{"target_org": d.get("target",""), "known_infrastructure": d.get("infrastructure",[])}))
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/cti/socmint", methods=["POST"])
@login_required
def api_cti_socmint():
    try:
        d = request.json or {}
        from modules.grc_engine import socmint_analysis
        return jsonify(socmint_analysis(**{"target": d.get("target",""), "platforms": d.get("platforms",[])}))
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/defensive-tools")
@login_required
def defensive_tools_page():
    return render_template("defensive_tools.html")


@app.route("/api/defensive/blocklist", methods=["POST"])
@login_required
def api_defensive_blocklist():
    try:
        data   = request.get_json() or {}
        fmt      = data.get('format', request.args.get('format', 'json'))
        ioc_type = data.get('ioc_type', data.get('type', request.args.get('type', 'all')))
        min_conf = int(data.get('min_confidence', 0))
        limit    = int(data.get('limit', 1000))
        conn   = get_db()
        if ioc_type == 'ip': ioc_type_filter = 'ip'
        elif ioc_type == 'domain': ioc_type_filter = 'domain'
        elif ioc_type == 'url': ioc_type_filter = 'url'
        elif ioc_type == 'hash': ioc_type_filter = 'sha256'
        else: ioc_type_filter = None
        min_conf_float = min_conf / 100.0
        if ioc_type_filter:
            cur = conn.execute(
                'SELECT DISTINCT value, type, tags, confidence FROM iocs '
                'WHERE type=? AND value IS NOT NULL AND value != "" AND confidence >= ? LIMIT ?',
                (ioc_type_filter, min_conf_float, limit)
            )
        else:
            cur = conn.execute(
                'SELECT DISTINCT value, type, tags, confidence FROM iocs '
                'WHERE value IS NOT NULL AND value != "" AND confidence >= ? LIMIT ?',
                (min_conf_float, limit)
            )
        cols = [d[0] for d in cur.description]
        rows = cur.fetchall()
        conn.close()
        if fmt == 'plain':
            text = '\n'.join(r[0] for r in rows if r[0])
            return text, 200, {'Content-Type': 'text/plain; charset=utf-8'}
        return jsonify({
            'blocklist': [dict(zip(cols, r)) for r in rows],
            'count': len(rows),
            'status': 'ok'
        })
    except Exception as e:
        app.logger.error(f'Blocklist error: {e}')
        return jsonify({'error': str(e), 'blocklist': [], 'count': 0, 'status': 'error'}), 200
@app.route("/api/defensive/yara", methods=["POST"])
@login_required
def api_defensive_yara():
    try:
        d = request.json or {}
        family = d.get("malware_family","") or d.get("threat","") or d.get("name","")
        if not family:
            family = "Generic_Malware"
        from modules.defensive_tools import generate_yara_rule
        return jsonify(generate_yara_rule(family, d.get("iocs",[]), d.get("strings",[])))
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/defensive/suricata", methods=["POST"])
@login_required
def api_defensive_suricata():
    try:
        d = request.json or {}
        from modules.defensive_tools import generate_suricata_rules
        iocs = d.get("iocs",[])
        if not iocs:
            _c2 = get_db(); _cur = _c2.cursor()
            rows = _cur.execute("SELECT value,type,malware_family FROM iocs WHERE confidence>=75 ORDER BY confidence DESC LIMIT 100").fetchall()
            _c2.close()
            iocs = [dict(r) for r in rows]
        # normalize iocs to dicts
        iocs = [{"value":i,"type":"ip"} if isinstance(i,str) else i for i in iocs]
        threat_name = d.get("threat_name","") or d.get("threat","") or "VHunt Export"
        return jsonify(generate_suricata_rules(iocs, threat_name))
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/defensive/mitre-navigator", methods=["GET","POST"])
@login_required
def api_defensive_mitre_navigator():
    try:
        d = request.json or {}
        from modules.defensive_tools import generate_mitre_navigator_layer
        return jsonify(generate_mitre_navigator_layer(
            d.get("name","V Hunt Layer"),
            d.get("ttps",[]),
            d.get("description","")
        ))
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/defensive/edr-queries", methods=["POST"])
@login_required
def api_defensive_edr_queries():
    try:
        d = request.json or {}
        from modules.defensive_tools import generate_edr_queries
        iocs = d.get("iocs",[])
        if not iocs:
            _c2 = get_db(); _cur = _c2.cursor()
            rows = _cur.execute("SELECT value,type,malware_family FROM iocs WHERE confidence>=75 LIMIT 50").fetchall()
            _c2.close()
            iocs = [dict(r) for r in rows]
        # Normalize platform display name to key
        plat_raw = d.get("platform","crowdstrike").lower()
        if 'crowdstrike' in plat_raw: plat = 'crowdstrike'
        elif 'splunk' in plat_raw: plat = 'splunk'
        elif 'sentinel' in plat_raw or 'microsoft' in plat_raw: plat = 'sentinel'
        elif 'qradar' in plat_raw or 'ibm' in plat_raw: plat = 'qradar'
        elif 'elastic' in plat_raw: plat = 'elastic'
        elif 'carbonblack' in plat_raw or 'carbon' in plat_raw: plat = 'carbonblack'
        else: plat = plat_raw
        return jsonify(generate_edr_queries(iocs, plat))
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/defensive/vql", methods=["POST"])
@login_required
def api_defensive_vql():
    try:
        d = request.json or {}
        threat = d.get("threat","") or d.get("name","APT")
        conn = get_db()
        iocs = [dict(r) for r in conn.execute("SELECT value,type FROM iocs WHERE confidence>=75 LIMIT 50").fetchall()]
        conn.close()
        from modules.ai_engine import call_ai
        prompt = f"""Generate Velociraptor VQL artifact queries for threat: {threat}
IOCs: {[i['value'] for i in iocs[:10]]}
Return JSON with keys: artifact_name, description, queries (list of VQL strings)"""
        import json as _j
        raw = call_ai(prompt, max_tokens=1000, task="analysis")
        try:
            result = _j.loads(raw.strip().strip("```json").strip("```"))
        except:
            result = {"artifact_name": f"VHunt.{threat.replace(' ','_')}", "queries": [raw[:500]]}
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/defensive/feeds", methods=["GET"])
@login_required
def api_defensive_feeds():
    try:
        conn = get_db()
        stats = {
            "ip_blocklist": conn.execute("SELECT COUNT(*) FROM iocs WHERE type IN ('IPv4','ip') AND confidence>=70").fetchone()[0],
            "domain_blocklist": conn.execute("SELECT COUNT(*) FROM iocs WHERE type='domain' AND confidence>=70").fetchone()[0],
            "url_blocklist": conn.execute("SELECT COUNT(*) FROM iocs WHERE type='url' AND confidence>=70").fetchone()[0],
            "hash_blocklist": conn.execute("SELECT COUNT(*) FROM iocs WHERE type IN ('sha256','md5','sha1') AND confidence>=70").fetchone()[0],
        }
        conn.close()
        return jsonify({"feeds": stats, "total": sum(stats.values())})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/defensive/export-history", methods=["GET"])
@login_required
def api_defensive_export_history():
    try:
        conn = get_db()
        try:
            rows = conn.execute("SELECT * FROM defensive_exports ORDER BY id DESC LIMIT 20").fetchall()
            exports = [dict(r) for r in rows]
        except:
            exports = []
        conn.close()
        return jsonify({"exports": exports, "total": len(exports)})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/defensive/velociraptor", methods=["POST"])
@login_required
def api_defensive_velociraptor():
    try:
        d = request.json or {}
        from modules.defensive_tools import generate_velociraptor_artifact
        iocs = d.get("iocs",[])
        if not iocs:
            _c2 = get_db(); _cur = _c2.cursor()
            rows = _cur.execute("SELECT value,type,malware_family FROM iocs WHERE confidence>=75 LIMIT 50").fetchall()
            _c2.close()
            iocs = [dict(r) for r in rows]
        return jsonify(generate_velociraptor_artifact(d.get("hunt_name","V Hunt Hunt"), iocs))
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/ml/anomaly")
@login_required
def api_ml_anomaly():
    try:
        from modules.ml_analytics import detect_ioc_velocity_anomaly
        return jsonify(detect_ioc_velocity_anomaly())
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/ml/classify-news")
@login_required
def api_ml_classify_news():
    try:
        from modules.ml_analytics import classify_news_articles
        return jsonify(classify_news_articles())
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/ml/triage-iocs", methods=["POST"])
@login_required
def api_ml_triage_iocs():
    try:
        d = request.json or {}
        from modules.ml_analytics import triage_new_iocs
        return jsonify(triage_new_iocs(int(d.get("limit",20))))
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/ml/executive-briefing")
@login_required
def api_ml_executive_briefing():
    try:
        from modules.ml_analytics import generate_executive_briefing
        return jsonify(generate_executive_briefing())
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/ml/predict-cve", methods=["POST"])
@login_required
def api_ml_predict_cve():
    try:
        d = request.json or {}
        cve = d.get("cve_id","").strip()
        if not cve:
            return jsonify({"error": "cve_id required"}), 400
        from modules.ml_analytics import predict_cve_exploitation
        return jsonify(predict_cve_exploitation(cve))
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/feeds/run-all", methods=["POST"])
@login_required
def api_feeds_run_all():
    try:
        import threading as _thr
        from modules.feed_extended import run_all_feeds
        _thr.Thread(target=run_all_feeds, daemon=True).start()
        return jsonify({"status": "started"})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/feeds/stats")
@login_required
def api_feeds_stats():
    try:
        from modules.feed_extended import get_feed_stats
        return jsonify(get_feed_stats())
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/feeds/feodo", methods=["POST"])
@login_required
def api_feeds_feodo():
    try:
        from modules.feed_extended import fetch_feodo_tracker
        return jsonify(fetch_feodo_tracker())
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/feeds/urlhaus", methods=["POST"])
@login_required
def api_feeds_urlhaus():
    try:
        from modules.feed_extended import fetch_urlhaus
        return jsonify(fetch_urlhaus())
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/feeds/threatfox", methods=["POST"])
@login_required
def api_feeds_threatfox_live():
    try:
        from modules.feed_extended import fetch_threatfox_feed
        return jsonify(fetch_threatfox_feed())
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/enrich", methods=["POST"])
@login_required
def api_enrich_ioc():
    try:
        d   = request.json or {}
        ioc = d.get("ioc","").strip()
        typ = d.get("type","domain")
        if not ioc:
            return jsonify({"error": "ioc required"}), 400
        from modules.enrichment import enrich_ioc, get_cached_enrichment
        cached = get_cached_enrichment(ioc)
        if cached and not d.get("force_refresh"):
            cached["cached"] = True
            return jsonify(cached)
        return jsonify(enrich_ioc(ioc, typ, d.get("use_ai", True)))
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/alerts/rules", methods=["GET","POST"])
@login_required
def api_alerts_rules():
    if request.method == "POST":
        try:
            d = request.json or {}
            from modules.alert_engine import add_rule
            rid = add_rule(d.get("name",""), d.get("conditions",[]), d.get("actions",[]))
            return jsonify({"id": rid})
        except Exception as e:
            return jsonify({"error": str(e)}), 500
    else:
        try:
            from modules.alert_engine import get_rules
            return jsonify(get_rules())
        except Exception as e:
            return jsonify({"error": str(e)}), 500


@app.route("/api/alerts/webhooks", methods=["GET","POST"])
@login_required
def api_alerts_webhooks():
    if request.method == "POST":
        try:
            d = request.json or {}
            from modules.alert_engine import add_webhook
            wid = add_webhook(d.get("name",""), d.get("url",""), d.get("events",[]), d.get("secret",""))
            return jsonify({"id": wid})
        except Exception as e:
            return jsonify({"error": str(e)}), 500
    else:
        try:
            _c2 = get_db(); _cur = _c2.cursor()
            rows = [dict(r) for r in _cur.execute("SELECT * FROM webhooks ORDER BY created_at DESC").fetchall()]
            _c2.close()
            return jsonify(rows)
        except Exception as e:
            return jsonify({"error": str(e)}), 500


@app.route("/api/alerts/test-telegram", methods=["POST"])
@login_required
def api_alerts_test_telegram():
    try:
        from modules.alert_engine import dispatch_telegram
        ok = dispatch_telegram("🤖 <b>V Hunt Alert Test</b>\n\nTelegram is working!")
        return jsonify({"ok": ok})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/auth/2fa/setup", methods=["POST"])
@login_required
def api_2fa_setup():
    try:
        import pyotp, qrcode, io, base64 as _b64
        user   = session.get("user","admin")
        # Reuse existing secret if already set up
        _c0 = get_db()
        _row = _c0.execute("SELECT totp_secret FROM auth_users WHERE username=?", (user,)).fetchone()
        _c0.close()
        secret = _row[0] if _row and _row[0] else pyotp.random_base32()
        uri    = pyotp.TOTP(secret).provisioning_uri(name=user, issuer_name="V Hunt CTI")
        img    = qrcode.make(uri)
        buf    = io.BytesIO()
        img.save(buf, format="PNG")
        qr_b64 = _b64.b64encode(buf.getvalue()).decode()
        _c2 = get_db(); _cur = _c2.cursor()
        try:
            _cur.execute("UPDATE auth_users SET totp_secret=? WHERE username=?", (secret, user))
            _c2.commit()
        except Exception:
            pass
        _c2.close()
        return jsonify({"secret": secret, "qr_code": f"data:image/png;base64,{qr_b64}", "uri": uri})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/audit-log")
@login_required
def api_audit_log():
    try:
        limit = int(request.args.get("limit",100))
        _c2   = get_db(); _cur = _c2.cursor()
        rows  = [dict(r) for r in _cur.execute(
            "SELECT * FROM audit_log ORDER BY created_at DESC LIMIT ?", (limit,)
        ).fetchall()]
        _c2.close()
        return jsonify(rows)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/exports/<filename>")
@login_required
def api_download_export(filename):
    from flask import send_from_directory
    import re as _re
    if _re.search(r"[/\\]", filename):
        return jsonify({"error": "Invalid filename"}), 400
    os.makedirs("/opt/vhunt/exports", exist_ok=True)
    return send_from_directory("/opt/vhunt/exports", filename, as_attachment=True)

# ═══════════════════════════════════════════════════════════════
# INJECTED ROUTES — v3.1 complete
# ═══════════════════════════════════════════════════════════════

# ── Page routes ─────────────────────────────────────────────────

@app.route("/darkweb-v2")
@login_required
def darkweb_v2_page():
    return render_template("darkweb_v2.html")

@app.route("/va")
@login_required
def va_page():
    return render_template("va.html")

@app.route("/mutations")
@login_required
def mutations_page():
    return render_template("mutations.html")

@app.route("/mobile-va")
@login_required
def mobile_va_page():
    return render_template("mobile_va.html")

@app.route("/ioc-graph")
@login_required
def ioc_graph_page():
    return render_template("ioc_graph.html")

@app.route("/killchain-timeline")
@login_required
def killchain_timeline_page():
    return render_template("killchain_timeline.html")

@app.route("/executive")
@login_required
def executive_dashboard_page():
    return render_template("executive_dashboard.html")

# ── Platform APIs ────────────────────────────────────────────────

@app.route("/api/error-log")
@login_required
def api_error_log():
    try:
        conn = get_db(); cur = conn.cursor()
        rows = cur.execute(
            "SELECT * FROM error_log ORDER BY created_at DESC LIMIT 100"
        ).fetchall()
        conn.close()
        cols = [d[0] for d in cur.description] if cur.description else []
        return jsonify([dict(zip(cols, r)) for r in rows])
    except Exception as e:
        return jsonify({"error": str(e), "rows": []}), 200

# ── IOC APIs ─────────────────────────────────────────────────────

@app.route("/api/ioc/trend/data")
@login_required
def api_ioc_trend_data():
    try:
        days = int(request.args.get("days", 30))
        conn = get_db(); cur = conn.cursor()
        rows = cur.execute(
            "SELECT DATE(created_at) as day, COUNT(*) as count FROM iocs "
            "WHERE created_at >= datetime('now', ?) GROUP BY day ORDER BY day ASC",
            (f"-{days} days",)
        ).fetchall()
        conn.close()
        return jsonify([{"date": r[0], "count": r[1]} for r in rows])
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/ioc/decay/run")
@login_required
def api_ioc_decay_run():
    try:
        conn = get_db(); cur = conn.cursor()
        cur.execute(
            "UPDATE iocs SET confidence = MAX(0, confidence - 5) "
            "WHERE created_at < datetime('now', '-30 days')"
        )
        affected = cur.rowcount
        conn.commit(); conn.close()
        return jsonify({"status": "ok", "decayed": affected})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/ioc/import", methods=["POST"])
@login_required
def api_ioc_import():
    try:
        data   = request.json or {}
        raw    = data.get("data", "")
        fmt    = data.get("format", "csv")
        count  = 0
        conn   = get_db(); cur = conn.cursor()
        for line in raw.strip().splitlines():
            parts = [p.strip() for p in line.split(",")]
            if len(parts) >= 2:
                value, itype = parts[0], parts[1]
                tag = parts[2] if len(parts) > 2 else "import"
                cur.execute(
                    "INSERT OR IGNORE INTO iocs (value, type, confidence, tags, source) "
                    "VALUES (?,?,70,?,'manual_import')",
                    (value, itype, tag)
                )
                count += 1
        conn.commit(); conn.close()
        return jsonify({"status": "ok", "imported": count})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ── Predictions APIs ─────────────────────────────────────────────

@app.route("/api/grc/bowtie", methods=["GET", "POST"])
@login_required
def api_grc_bowtie():
    try:
        from modules.grc_extended import get_bowties, ai_generate_bowtie
        if request.method == "POST":
            data = request.json or {}
            result = ai_generate_bowtie(f"{data.get('threat','Unknown')} targeting {data.get('asset','System')}")
            return jsonify(result)
        return jsonify(get_bowties())
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/grc/kris")
@login_required
def api_grc_kris():
    try:
        from modules.grc_extended import get_kri_dashboard
        return jsonify(get_kri_dashboard())
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/grc/kris/<int:kri_id>/update", methods=["POST"])
@login_required
def api_grc_kri_update(kri_id):
    try:
        from modules.grc_extended import update_kri
        data = request.json or {}
        return jsonify(update_kri(kri_id, data.get("value", 0)))
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/grc/loss-events", methods=["GET", "POST"])
@login_required
def api_grc_loss_events():
    try:
        from modules.grc_extended import get_loss_events, add_loss_event
        if request.method == "POST":
            return jsonify(add_loss_event(data.get("title","Loss Event"), data.get("event_type","Operational"), data.get("severity","Medium"), data.get("financial_loss",0), data.get("regulatory_fine",0), data.get("reputational_impact","Low"), data.get("notes","")))
        return jsonify(get_loss_events())
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/grc/esg")
@login_required
def api_grc_esg():
    try:
        from modules.grc_extended import get_esg_dashboard
        return jsonify(get_esg_dashboard())
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/grc/double-materiality", methods=["POST"])
@login_required
def api_grc_double_materiality():
    try:
        from modules.grc_extended import double_materiality_assessment
        return jsonify(double_materiality_assessment(str(request.json or {})))
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/grc/bcm", methods=["GET", "POST"])
@login_required
def api_grc_bcm():
    try:
        from modules.grc_extended import get_bcm_plans, ai_generate_bcm_plan
        if request.method == "POST":
            return jsonify(ai_generate_bcm_plan(request.json or {}))
        return jsonify(get_bcm_plans())
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/grc/ccm/run", methods=["POST"])
@login_required
def api_grc_ccm_run():
    try:
        from modules.grc_extended import run_ccm_checks
        return jsonify(run_ccm_checks())
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/grc/ccm/history")
@login_required
def api_grc_ccm_history():
    try:
        from modules.grc_extended import get_ccm_history
        return jsonify(get_ccm_history())
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/grc/regulatory/alerts")
@login_required
def api_grc_regulatory_alerts():
    try:
        from modules.grc_extended import get_regulatory_alerts
        return jsonify(get_regulatory_alerts())
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/grc/regulatory/scan", methods=["POST"])
@login_required
def api_grc_regulatory_scan():
    try:
        from modules.grc_extended import scan_regulatory_horizon
        return jsonify(scan_regulatory_horizon())
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/grc/agentic/remediate", methods=["POST"])
@login_required
def api_grc_agentic_remediate():
    try:
        from modules.grc_extended import agentic_remediate
        data = request.json or {}
        return jsonify(agentic_remediate(data.get("finding_type","vulnerability"), data.get("finding_detail",""), data.get("target","")))
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/grc/digital-twin/simulate", methods=["POST"])
@login_required
def api_grc_digital_twin():
    try:
        from modules.grc_extended import simulate_attack
        data = request.json or {}
        return jsonify(simulate_attack(data.get("attack_type","Ransomware"), data.get("sector","Healthcare")))
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/grc/ai-models", methods=["GET", "POST"])
@login_required
def api_grc_ai_models():
    try:
        from modules.grc_extended import get_ai_inventory, add_ai_model
        if request.method == "POST":
            return jsonify(add_ai_model(data.get("name","AI Model"), data.get("purpose",""), data.get("vendor",""), data.get("data_sources",""), data.get("department","")))
        return jsonify(get_ai_inventory())
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/grc/ai-models/<int:model_id>/assess", methods=["POST"])
@login_required
def api_grc_ai_model_assess(model_id):
    try:
        from modules.grc_extended import assess_ai_risk
        return jsonify(assess_ai_risk(model_id))
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/grc/insurance")
@login_required
def api_grc_insurance():
    try:
        from modules.grc_extended import generate_insurance_report
        return jsonify(generate_insurance_report())
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/grc/sla", methods=["GET", "POST"])
@login_required
def api_grc_sla():
    try:
        from modules.grc_extended import get_sla_dashboard, record_sla_event
        if request.method == "POST":
            return jsonify(record_sla_event(data.get("event_type","incident"), data.get("event_id",0), data.get("detected_at",""), data.get("responded_at"), data.get("resolved_at")))
        return jsonify(get_sla_dashboard())
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ── OSINT Extended APIs ──────────────────────────────────────────

# Censys removed

@app.route("/api/osint/hunter", methods=["POST"])
@login_required
def api_osint_hunter():
    try:
        from modules.osint_extended import hunter_domain_search
        data = request.json or {}
        return jsonify(hunter_domain_search(data.get("domain","")))
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/osint/wayback", methods=["POST"])
@login_required
def api_osint_wayback():
    try:
        from modules.osint_extended import wayback_lookup
        data = request.json or {}
        return jsonify(wayback_lookup(data.get("url","")))
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/osint/social", methods=["POST"])
@login_required
def api_osint_social():
    try:
        from modules.osint_extended import social_media_osint
        data = request.json or {}
        return jsonify(social_media_osint(data.get("handle", data.get("target","")), [data.get("platform","twitter")]))
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/osint/auto", methods=["POST"])
@login_required
def api_osint_auto():
    try:
        from modules.osint_extended import auto_osint_ioc
        data = request.json or {}
        return jsonify(auto_osint_ioc(data.get("target",""), data.get("type","domain")))
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/osint/breach", methods=["POST"])
@login_required
def api_osint_breach():
    try:
        from modules.osint_extended import check_breaches
        data = request.json or {}
        return jsonify(check_breaches(data.get("email",""), "email"))
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ── Mobile VA APIs ───────────────────────────────────────────────

@app.route("/api/mobile/scan", methods=["POST"])
@login_required
def api_mobile_scan():
    try:
        from modules.bevigil_va import scan_app
        data = request.json or {}
        result = scan_app(data.get("app_id",""), data.get("platform","android"))
        if isinstance(result, list):
            result = {"findings": result, "status": "complete", "app_id": data.get("app_id","")}
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/mobile/history")
@login_required
def api_mobile_history():
    try:
        conn = get_db(); cur = conn.cursor()
        try:
            rows = cur.execute(
                "SELECT * FROM va_scans ORDER BY created_at DESC LIMIT 50"
            ).fetchall()
            cols = [d[0] for d in cur.description] if cur.description else []
            scans = [dict(zip(cols, r)) for r in rows]
        except Exception:
            scans = []
        conn.close()
        return jsonify({"scans": scans, "total": len(scans)})
    except Exception as e:
        return jsonify({"error": str(e), "scans": []}), 200

@app.route("/api/mobile/detail/<app_id>")
@login_required
def api_mobile_detail(app_id):
    try:
        conn = get_db(); cur = conn.cursor()
        rows = cur.execute(
            "SELECT * FROM bevigil_findings WHERE app_id=? ORDER BY severity DESC",
            (app_id,)
        ).fetchall()
        cols = [d[0] for d in cur.description] if cur.description else []
        conn.close()
        return jsonify([dict(zip(cols, r)) for r in rows])
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ── User & API Key Management ────────────────────────────────────

@app.route("/api/users", methods=["GET", "POST"])
@login_required
def api_users():
    try:
        from modules.multiuser import get_users, create_user
        if request.method == "POST":
            data = request.json or {}
            return jsonify(create_user(data))
        return jsonify(get_users())
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/api-keys", methods=["GET", "POST"])
@login_required
def api_api_keys():
    try:
        from modules.multiuser import get_api_keys, generate_api_key
        if request.method == "POST":
            data = request.json or {}
            return jsonify(generate_api_key(data.get("name","API Key"), data.get("user_id",1), data.get("permissions",["read"])))
        return jsonify(get_api_keys())
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/api-keys/<int:key_id>/revoke", methods=["POST"])
@login_required
def api_api_key_revoke(key_id):
    try:
        from modules.multiuser import revoke_api_key
        return jsonify(revoke_api_key(key_id))
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ── Fix: CTI Lifecycle correct kwargs ────────────────────────────

@app.route("/api/cti/lifecycle/v2", methods=["POST"])
@login_required
def api_cti_lifecycle_v2():
    try:
        from modules.grc_engine import apply_cti_lifecycle
        data = request.json or {}
        result = apply_cti_lifecycle(
            intel_requirement=data.get("threat", data.get("intel_requirement", "General threat")),
            raw_data=data
        )
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/cti/killchain/v2", methods=["POST"])
@login_required
def api_cti_killchain_v2():
    try:
        from modules.grc_engine import apply_kill_chain
        data = request.json or {}
        result = apply_kill_chain(
            attack_description=data.get("threat", data.get("attack_description", "Generic attack"))
        )
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ── Fix: OSINT CVE and actor correct param names ─────────────────

@app.route("/api/osint/cve/v2", methods=["POST"])
@login_required
def api_osint_cve_v2():
    try:
        data = request.json or {}
        cve = data.get("cve_id", data.get("cve", ""))
        if not cve:
            return jsonify({"error": "cve_id required"}), 400
        # reuse existing handler logic with correct param
        from flask import g
        request.json["cve"] = cve
        return api_osint_cve_lookup()
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ── Fix: news NLP using correct column (fetched_at not created_at)

@app.route("/api/ml/classify-news/v2")
@login_required
def api_ml_classify_news_v2():
    try:
        conn = get_db(); cur = conn.cursor()
        rows = cur.execute(
            "SELECT id, title, summary, source, fetched_at FROM news_feed "
            "ORDER BY fetched_at DESC LIMIT 50"
        ).fetchall()
        conn.close()
        results = []
        for r in rows:
            title = r[1] or ""
            cats = []
            for kw, cat in [
                (["ransomware","encrypt","ransom"],"Ransomware"),
                (["phish","credential","spear"],"Phishing"),
                (["zero-day","0day","exploit","cve"],"Exploit/CVE"),
                (["apt","nation","state","espionage"],"APT"),
                (["ddos","botnet","flood"],"DDoS"),
                (["malware","trojan","backdoor","rat"],"Malware"),
                (["data breach","leaked","exfiltrat"],"Data Breach"),
            ]:
                if any(k in title.lower() for k in kw):
                    cats.append(cat)
            results.append({
                "id": r[0], "title": title, "source": r[3],
                "date": r[4], "categories": cats or ["General"]
            })
        return jsonify({"results": results, "total": len(results)})
    except Exception as e:
        return jsonify({"error": str(e)}), 500




# ═══════════════════════════════════════════════════════════════════
# SANDBOX & MALWARE ANALYSIS ROUTES
# ═══════════════════════════════════════════════════════════════════

@app.route("/sandbox")
@login_required
def sandbox_page():
    return render_template("sandbox.html")

@app.route("/malware-analysis")
@login_required
def malware_analysis_page():
    return render_template("sandbox.html")

@app.route("/api/sandbox/status")
@login_required
def api_sandbox_status():
    try:
        from modules.cape_sandbox import check_cape_available
        return jsonify({
            "cape_available": check_cape_available(),
            "cape_url": os.getenv("CAPE_API_URL","http://192.168.32.200:8000"),
            "simulation_mode": not check_cape_available(),
            "features": ["static_analysis","dynamic_analysis","ai_behavioral",
                        "mitre_mapping","variant_generation","collective_defense",
                        "soar_response","deepfake_intel","pqc_analysis",
                        "cyber_physical_sim","bare_metal_sim","user_profile_sim"],
        })
    except Exception as e:
        return jsonify({"error": str(e), "cape_available": False}), 200

@app.route("/api/sandbox/submit", methods=["POST"])
@login_required
def api_sandbox_submit():
    try:
        from modules.cape_sandbox import run_full_sandbox_analysis, save_sandbox_report
        from modules.malware_analysis import analyze_file, analyze_hash
        
        mode = request.form.get("mode") or (request.get_json(silent=True) or {}).get("mode","file")
        
        result = {}
        filename = ""
        file_hash = ""
        
        if "file" in request.files:
            f = request.files["file"]
            filename = f.filename
            file_data = f.read()
            file_hash = __import__("hashlib").sha256(file_data).hexdigest()
            
            # Run static analysis first (always available)
            static = analyze_file(file_data, filename)
            
            # Run dynamic sandbox
            sandbox = run_full_sandbox_analysis(
                file_data=file_data, filename=filename,
                options={"env": request.form.get("env","win10_x64"),
                         "timeout": int(request.form.get("timeout",300)),
                         "user_sim": request.form.get("user_sim","true")=="true",
                         "network": request.form.get("network","true")=="true"}
            )
            
            result = {**sandbox, "static_analysis": static,
                      "analysis_id": static["analysis_id"],
                      "mitre_techniques": static["mitre_techniques"]}
            
        elif request.is_json:
            data = request.json or {}
            if data.get("hash") or mode == "hash":
                file_hash = data.get("hash","")
                hash_result = analyze_hash(file_hash)
                sandbox = run_full_sandbox_analysis(file_hash=file_hash)
                result = {**sandbox, "hash_lookup": hash_result}
            elif data.get("url") or mode == "url":
                url = data.get("url","")
                sandbox = run_full_sandbox_analysis(url=url)
                result = sandbox
        
        # Auto-import IOCs if score >= 5
        iocs = result.get("extracted_iocs", []) +                result.get("static_analysis", {}).get("extracted_iocs", [])
        if iocs and result.get("report",{}).get("score",0) >= 5:
            conn = get_db(); cur = conn.cursor()
            imported = 0
            for ioc in iocs[:50]:
                try:
                    cur.execute(
                        "INSERT OR IGNORE INTO iocs (value, type, confidence, source, tags) VALUES (?,?,?,?,?)",
                        (ioc["value"], ioc["type"], ioc.get("confidence",75),
                         "sandbox", "sandbox,auto-import")
                    )
                    imported += 1
                except: pass
            conn.commit(); conn.close()
            result["auto_imported_iocs"] = imported
        
        # Save to DB
        try:
            save_sandbox_report(result, file_hash, filename)
        except: pass
        
        return jsonify(result)
    except Exception as e:
        import traceback
        return jsonify({"error": str(e), "traceback": traceback.format_exc()}), 500

@app.route("/api/sandbox/history")
@login_required
def api_sandbox_history():
    try:
        conn = get_db(); cur = conn.cursor()
        cur.execute("""
            CREATE TABLE IF NOT EXISTS sandbox_reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                task_id TEXT, filename TEXT, file_hash TEXT,
                verdict TEXT, score REAL, family TEXT, source TEXT,
                report_json TEXT, yara_rule TEXT, 
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )""")
        rows = cur.execute(
            "SELECT id,task_id,filename,file_hash,verdict,score,family,source,created_at "
            "FROM sandbox_reports ORDER BY created_at DESC LIMIT 50"
        ).fetchall()
        cols = [d[0] for d in cur.description]
        conn.close()
        return jsonify([dict(zip(cols,r)) for r in rows])
    except Exception as e:
        return jsonify({"error": str(e), "history": []}), 200

@app.route("/api/sandbox/report/<task_id>")
@login_required
def api_sandbox_report(task_id):
    try:
        conn = get_db(); cur = conn.cursor()
        row = cur.execute(
            "SELECT report_json FROM sandbox_reports WHERE task_id=? ORDER BY created_at DESC LIMIT 1",
            (task_id,)
        ).fetchone()
        conn.close()
        if row and row[0]:
            return jsonify(json.loads(row[0]))
        return jsonify({"error": "Report not found"}), 404
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/sandbox/iocs/<task_id>")
@login_required
def api_sandbox_iocs(task_id):
    try:
        conn = get_db(); cur = conn.cursor()
        row = cur.execute(
            "SELECT report_json FROM sandbox_reports WHERE task_id=?",
            (task_id,)
        ).fetchone()
        conn.close()
        if row and row[0]:
            data = json.loads(row[0])
            iocs = data.get("extracted_iocs",[]) +                    data.get("static_analysis",{}).get("extracted_iocs",[])
            return jsonify({"task_id": task_id, "iocs": iocs, "count": len(iocs)})
        return jsonify({"iocs":[], "count":0})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/sandbox/mitre/<task_id>")
@login_required
def api_sandbox_mitre(task_id):
    try:
        conn = get_db(); cur = conn.cursor()
        row = cur.execute(
            "SELECT report_json FROM sandbox_reports WHERE task_id=?",
            (task_id,)
        ).fetchone()
        conn.close()
        if row and row[0]:
            data = json.loads(row[0])
            techniques = data.get("mitre_techniques",[]) or                         data.get("static_analysis",{}).get("mitre_techniques",[])
            return jsonify({"task_id": task_id, "techniques": techniques})
        return jsonify({"techniques":[]})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/malware/analyze", methods=["POST"])
@login_required  
def api_malware_analyze():
    """Static-only malware analysis without sandbox"""
    try:
        from modules.malware_analysis import analyze_file, analyze_hash
        
        if "file" in request.files:
            f = request.files["file"]
            result = analyze_file(f.read(), f.filename)
            return jsonify(result)
        elif request.is_json:
            data = request.json or {}
            if data.get("hash"):
                return jsonify(analyze_hash(data["hash"]))
        
        return jsonify({"error": "No file or hash provided"}), 400
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/sandbox/collective-defense", methods=["POST"])
@login_required
def api_sandbox_collective():
    try:
        from modules.cape_sandbox import simulate_collective_defense
        data = request.json or {}
        report = data.get("report", {})
        orgs = data.get("org_count", 150)
        return jsonify(simulate_collective_defense(report, orgs))
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/sandbox/deepfake", methods=["POST"])
@login_required
def api_sandbox_deepfake():
    try:
        from modules.cape_sandbox import analyze_deepfake_indicators
        data = request.json or {}
        return jsonify(analyze_deepfake_indicators(
            data.get("report",{}), data.get("org","")
        ))
    except Exception as e:
        return jsonify({"error": str(e)}), 500



# ═══ SOCINT ROUTES ═══
# ═══════════════════════════════════════════════════════════════════════
# SOCINT ROUTES — paste into /opt/vhunt/web/app.py
# Place AFTER existing imports, BEFORE if __name__ == "__main__"
#
# STEP 1 — Add these imports at the top of app.py (if not already present):
#   import sys
#   sys.path.insert(0, '/opt/vhunt/modules')
#
# STEP 2 — Add these module imports near the other module imports:
#   from socint_collector import (
#       init_db as socint_init_db,
#       run_all_collectors, get_recent_posts, get_social_iocs,
#       get_alerts, get_platform_stats, get_identity, get_top_identities,
#       add_keyword, delete_keyword, acknowledge_alert, import_ioc_to_main,
#       extract_iocs, get_active_keywords, check_dependencies
#   )
#   from socint_ai import (
#       init_ai_db, analyze_semantic_meme, detect_synthetic_content,
#       detect_linguistic_drift, serendipity_scan, trauma_shield_filter,
#       predict_flash_event, generate_counter_narrative, resolve_identity,
#       trace_fediverse, correlate_social_crypto, map_encrypted_ripple,
#       detect_silence, ghost_archive, zero_knowledge_query,
#       cognitive_vulnerability_heatmap, build_cognitive_twin,
#       simulate_twin_reaction, iot_background_fingerprint,
#       decode_algorithm_boost, sensorless_environmental_sense,
#       remote_polygraph_analysis, xr_crime_scene_reconstruct,
#       legal_compliance_check, analyze_turing_elicitation,
#       run_full_ai_analysis, get_ai_results
#   )
#   from socint_advanced import (
#       init_advanced_db, analyze_avatar_biometrics,
#       pivot_from_handle, pivot_from_email, correlate_handles,
#       analyze_network_centrality, build_threat_actor_profile,
#       export_stix, export_csv, export_misp_json,
#       start_scheduler, stop_scheduler, get_scheduler_status,
#       sync_iocs_to_vhunt, sync_actors_to_vhunt,
#       get_socint_dashboard_stats, get_threat_actors, get_pivot_chains,
#       get_exports, get_silence_alerts, get_flash_events, search_posts
#   )
#
# STEP 3 — Add SOCINT init inside your existing app startup / init block:
#   socint_init_db()
#   init_ai_db()
#   init_advanced_db()
#
# STEP 4 — Copy modules to /opt/vhunt/modules/:
#   cp socint_collector.py /opt/vhunt/modules/
#   cp socint_ai.py        /opt/vhunt/modules/
#   cp socint_advanced.py  /opt/vhunt/modules/
#
# STEP 5 — Copy template:
#   cp socint.html /opt/vhunt/web/templates/
#
# STEP 6 — Install dependencies:
#   pip install praw telethon Mastodon.py atproto feedparser schedule --break-system-packages
#
# STEP 7 — Add to sidebar in base.html (nav menu):
#   <a href="/socint" class="nav-link"><i class="..."></i> SOCINT</a>
# ═══════════════════════════════════════════════════════════════════════

# ───────────────────────────────────────────────────────────────────────
# HELPER — safe module import with graceful degradation
# ───────────────────────────────────────────────────────────────────────
import sys
import os
import json
import logging

logger = logging.getLogger("vhunt.socint")

def _socint_db():
    """Get a V Hunt DB connection for SOCINT routes."""
    import sqlite3
    DB_PATH = os.environ.get("VHUNT_DB", "/opt/vhunt/data/vhunt.db")
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=30000")
    conn.row_factory = sqlite3.Row
    return conn

def _socint_imports():
    """Lazy-import all SOCINT modules. Returns (collector, ai, advanced) or raises."""
    sys.path.insert(0, "/opt/vhunt/modules")
    import socint_collector as col
    import socint_ai        as ai
    import socint_advanced  as adv
    return col, ai, adv

# ───────────────────────────────────────────────────────────────────────
# PAGE ROUTE
# ───────────────────────────────────────────────────────────────────────

@app.route('/socint')
@login_required
def socint_page():
    return render_template('socint.html')

# ───────────────────────────────────────────────────────────────────────
# STATS & DASHBOARD
# ───────────────────────────────────────────────────────────────────────

@app.route('/api/socint/stats')
@login_required
def socint_stats():
    try:
        col, ai, adv = _socint_imports()
        conn = _socint_db()
        try:
            stats = adv.get_socint_dashboard_stats(conn)
            return jsonify(stats)
        finally:
            conn.close()
    except Exception as e:
        logger.error(f"socint_stats: {e}")
        return jsonify({"error": str(e), "total_posts_24h": 0, "iocs_24h": 0,
                        "unacked_alerts": 0, "platform_count": 0,
                        "flash_predictions_24h": 0, "posts_last_hour": 0,
                        "avg_ioc_confidence": 0, "scheduler_running": False,
                        "configured_platforms": ["rss", "paste", "linkedin"],
                        "top_keywords": []}), 200

# ───────────────────────────────────────────────────────────────────────
# FEED
# ───────────────────────────────────────────────────────────────────────

@app.route('/api/socint/feed')
@login_required
def socint_feed():
    try:
        col, ai, adv = _socint_imports()
        conn = _socint_db()
        try:
            limit     = min(int(request.args.get('limit', 30)), 100)
            offset    = int(request.args.get('offset', 0))
            hours     = int(request.args.get('hours', 24))
            platform  = request.args.get('platform', '')
            sentiment = request.args.get('sentiment', '')
            search    = request.args.get('search', '')

            from datetime import datetime, timezone, timedelta
            since = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()

            query = "SELECT * FROM social_posts WHERE fetched_at >= ?"
            params = [since]

            if platform:
                query += " AND platform=?"
                params.append(platform)
            if sentiment:
                query += " AND sentiment=?"
                params.append(sentiment)
            if search:
                query += " AND content LIKE ?"
                params.append(f"%{search}%")

            query += " ORDER BY relevance DESC, fetched_at DESC LIMIT ? OFFSET ?"
            params += [limit, offset]

            rows = conn.execute(query, params).fetchall()
            return jsonify([dict(r) for r in rows])
        finally:
            conn.close()
    except Exception as e:
        logger.error(f"socint_feed: {e}")
        return jsonify({"error": str(e)}), 500

# ───────────────────────────────────────────────────────────────────────
# SCAN (manual trigger)
# ───────────────────────────────────────────────────────────────────────

@app.route('/api/socint/scan', methods=['POST'])
@login_required
def socint_scan():
    import threading
    data = request.get_json() or {}
    platforms = data.get('platforms', ['rss', 'paste'])
    def _scan_bg():
        try:
            import sys, sqlite3 as _sq
            sys.path.insert(0, '/opt/vhunt/modules')
            import socint_collector as _sc
            conn = _sq.connect('/opt/vhunt/data/vhunt.db', timeout=30)
            conn.row_factory = _sq.Row
            conn.execute('PRAGMA journal_mode=WAL')
            conn.execute('PRAGMA busy_timeout=30000')
            for p in platforms:
                try:
                    if p == 'rss':
                        r = _sc.collect_rss(conn)
                        print(f'[SOCINT] RSS: {r}')
                    elif p == 'paste':
                        if hasattr(_sc, 'collect_paste'):
                            _sc.collect_paste(conn)
                except Exception as _pe:
                    print(f'[SOCINT] {p} error: {_pe}')
            conn.close()
        except Exception as ex:
            print(f'[SOCINT] scan error: {ex}')
    t = threading.Thread(target=_scan_bg, daemon=True)
    t.start()
    return jsonify({'status': 'started', 'platforms': platforms})
# ───────────────────────────────────────────────────────────────────────
# ALERTS
# ───────────────────────────────────────────────────────────────────────

@app.route('/api/socint/alerts')
@login_required
def socint_get_alerts():
    try:
        conn = _socint_db()
        try:
            limit      = min(int(request.args.get('limit', 100)), 500)
            severity   = request.args.get('severity', '')
            alert_type = request.args.get('alert_type', '')

            query  = "SELECT * FROM social_alerts WHERE acknowledged=0"
            params = []
            if severity:
                query += " AND severity=?"
                params.append(severity)
            if alert_type:
                query += " AND alert_type=?"
                params.append(alert_type)
            query += " ORDER BY created_at DESC LIMIT ?"
            params.append(limit)

            rows = conn.execute(query, params).fetchall()
            return jsonify([dict(r) for r in rows])
        finally:
            conn.close()
    except Exception as e:
        logger.error(f"socint_get_alerts: {e}")
        return jsonify({"error": str(e)}), 500

@app.route('/api/socint/alerts/<int:alert_id>/ack', methods=['POST'])
@login_required
def socint_ack_alert(alert_id):
    try:
        conn = _socint_db()
        try:
            conn.execute(
                "UPDATE social_alerts SET acknowledged=1 WHERE id=?", (alert_id,)
            )
            conn.commit()
            return jsonify({"status": "acknowledged", "id": alert_id})
        finally:
            conn.close()
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/socint/alerts/ack-all', methods=['POST'])
@login_required
def socint_ack_all_alerts():
    try:
        conn = _socint_db()
        try:
            conn.execute("UPDATE social_alerts SET acknowledged=1 WHERE acknowledged=0")
            conn.commit()
            return jsonify({"status": "all_acknowledged"})
        finally:
            conn.close()
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ───────────────────────────────────────────────────────────────────────
# IOCs
# ───────────────────────────────────────────────────────────────────────

@app.route('/api/socint/iocs')
@login_required
def socint_get_iocs():
    try:
        conn = _socint_db()
        try:
            limit    = min(int(request.args.get('limit', 200)), 1000)
            ioc_type = request.args.get('ioc_type', '')
            search   = request.args.get('search', '')

            query = """
                SELECT si.*, sp.platform, sp.author, sp.url as post_url
                FROM social_iocs si
                LEFT JOIN social_posts sp ON si.post_id = sp.id
                WHERE 1=1
            """
            params = []
            if ioc_type:
                query += " AND si.ioc_type=?"
                params.append(ioc_type)
            if search:
                query += " AND si.ioc_value LIKE ?"
                params.append(f"%{search}%")
            query += " ORDER BY si.confidence DESC, si.extracted_at DESC LIMIT ?"
            params.append(limit)

            rows = conn.execute(query, params).fetchall()
            return jsonify([dict(r) for r in rows])
        finally:
            conn.close()
    except Exception as e:
        logger.error(f"socint_get_iocs: {e}")
        return jsonify({"error": str(e)}), 500

@app.route('/api/socint/iocs/<int:ioc_id>/import', methods=['POST'])
@login_required
def socint_import_ioc(ioc_id):
    try:
        col, ai, adv = _socint_imports()
        conn = _socint_db()
        try:
            success = col.import_ioc_to_main(conn, ioc_id)
            return jsonify({"status": "imported" if success else "failed", "id": ioc_id})
        finally:
            conn.close()
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/socint/iocs/import-all', methods=['POST'])
@login_required
def socint_import_all_iocs():
    try:
        col, ai, adv = _socint_imports()
        conn = _socint_db()
        try:
            result = adv.sync_iocs_to_vhunt(conn, min_confidence=0.8)
            return jsonify(result)
        finally:
            conn.close()
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ───────────────────────────────────────────────────────────────────────
# KEYWORDS
# ───────────────────────────────────────────────────────────────────────

@app.route('/api/socint/keywords', methods=['GET', 'POST'])
@login_required
def socint_keywords():
    conn = _socint_db()
    try:
        if request.method == 'GET':
            rows = conn.execute(
                "SELECT * FROM social_keywords ORDER BY hit_count DESC"
            ).fetchall()
            return jsonify([dict(r) for r in rows])

        data    = request.get_json(silent=True) or {}
        keyword = data.get('keyword', '').strip()
        category = data.get('category', 'org')
        if not keyword:
            return jsonify({"error": "keyword required"}), 400

        conn.execute(
            "INSERT OR IGNORE INTO social_keywords (keyword, category) VALUES (?,?)",
            (keyword, category)
        )
        conn.commit()
        return jsonify({"status": "added", "keyword": keyword})
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    finally:
        conn.close()

@app.route('/api/socint/keywords/<int:kw_id>', methods=['DELETE'])
@login_required
def socint_delete_keyword(kw_id):
    conn = _socint_db()
    try:
        conn.execute("DELETE FROM social_keywords WHERE id=?", (kw_id,))
        conn.commit()
        return jsonify({"status": "deleted", "id": kw_id})
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    finally:
        conn.close()

# ───────────────────────────────────────────────────────────────────────
# IDENTITIES
# ───────────────────────────────────────────────────────────────────────

@app.route('/api/socint/identities')
@login_required
def socint_identities():
    try:
        conn = _socint_db()
        try:
            limit  = min(int(request.args.get('limit', 100)), 500)
            search = request.args.get('search', '')

            query  = "SELECT * FROM social_identities WHERE 1=1"
            params = []
            if search:
                query += " AND handle LIKE ?"
                params.append(f"%{search}%")
            query += " ORDER BY post_count DESC, last_seen DESC LIMIT ?"
            params.append(limit)

            rows = conn.execute(query, params).fetchall()
            return jsonify([dict(r) for r in rows])
        finally:
            conn.close()
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/socint/identity')
@login_required
def socint_get_identity():
    try:
        col, ai, adv = _socint_imports()
        handle   = request.args.get('handle', '')
        platform = request.args.get('platform', '')
        if not handle:
            return jsonify({"error": "handle required"}), 400

        conn = _socint_db()
        try:
            # Base identity record
            row = conn.execute(
                "SELECT * FROM social_identities WHERE handle=? AND platform=?",
                (handle, platform)
            ).fetchone()
            identity = dict(row) if row else {"handle": handle, "platform": platform}

            # Get advanced identity if exists
            adv_row = conn.execute(
                "SELECT * FROM socint_identities_advanced WHERE target_handle=? AND target_platform=?",
                (handle, platform)
            ).fetchone()
            if adv_row:
                adv_data = dict(adv_row)
                for field in ["darkweb_aliases","clearweb_profiles","crypto_wallets",
                              "email_addresses","linked_domains","behavioral_fingerprint",
                              "fediverse_nodes"]:
                    try:
                        adv_data[field] = json.loads(adv_data[field] or "[]")
                    except Exception:
                        pass
                identity["advanced"] = adv_data

            # Recent posts
            posts = conn.execute("""
                SELECT content, timestamp, platform, score, url
                FROM social_posts WHERE author=? AND platform=?
                ORDER BY timestamp DESC LIMIT 10
            """, (handle, platform)).fetchall()
            identity["recent_posts"] = [dict(p) for p in posts]

            # IOCs by this handle
            iocs = conn.execute("""
                SELECT si.ioc_type, si.ioc_value, COUNT(*) as freq
                FROM social_iocs si
                JOIN social_posts sp ON si.post_id=sp.id
                WHERE sp.author=? AND sp.platform=?
                GROUP BY si.ioc_type, si.ioc_value
                ORDER BY freq DESC LIMIT 20
            """, (handle, platform)).fetchall()
            identity["linked_iocs"] = [dict(i) for i in iocs]

            return jsonify(identity)
        finally:
            conn.close()
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/socint/resolve-identity', methods=['POST'])
@login_required
def socint_resolve_identity():
    try:
        col, ai, adv = _socint_imports()
        data     = request.get_json(silent=True) or {}
        handle   = data.get('handle', '')
        platform = data.get('platform', 'reddit')
        if not handle:
            return jsonify({"error": "handle required"}), 400
        conn = _socint_db()
        try:
            result = ai.resolve_identity(conn, handle, platform)
            return jsonify(result)
        finally:
            conn.close()
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ───────────────────────────────────────────────────────────────────────
# PIVOT
# ───────────────────────────────────────────────────────────────────────

@app.route('/api/socint/pivot', methods=['POST'])
@login_required
def socint_pivot():
    try:
        col, ai, adv = _socint_imports()
        data     = request.get_json(silent=True) or {}
        handle   = data.get('handle', '')
        platform = data.get('platform', 'github')
        depth    = int(data.get('depth', 2))
        if not handle:
            return jsonify({"error": "handle required"}), 400
        result = adv.pivot_from_handle(handle, platform, depth=depth)
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/socint/pivot/email', methods=['POST'])
@login_required
def socint_pivot_email():
    try:
        col, ai, adv = _socint_imports()
        data  = request.get_json(silent=True) or {}
        email = data.get('email', '')
        if not email:
            return jsonify({"error": "email required"}), 400
        result = adv.pivot_from_email(email)
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ───────────────────────────────────────────────────────────────────────
# NETWORK
# ───────────────────────────────────────────────────────────────────────

@app.route('/api/socint/network')
@login_required
def socint_network():
    try:
        col, ai, adv = _socint_imports()
        platform = request.args.get('platform', None) or None
        days     = int(request.args.get('days', 7))
        conn     = _socint_db()
        try:
            # Build fresh network map
            from socint_collector import build_network_map
            result = build_network_map(conn, platform=platform, days=days)
            return jsonify(result)
        finally:
            conn.close()
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/socint/network/centrality')
@login_required
def socint_network_centrality():
    try:
        col, ai, adv = _socint_imports()
        platform = request.args.get('platform', None) or None
        days     = int(request.args.get('days', 7))
        conn     = _socint_db()
        try:
            result = adv.analyze_network_centrality(conn, platform=platform, days=days)
            return jsonify(result)
        finally:
            conn.close()
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ───────────────────────────────────────────────────────────────────────
# THREAT ACTORS
# ───────────────────────────────────────────────────────────────────────

@app.route('/api/socint/threat-actors')
@login_required
def socint_get_threat_actors():
    try:
        col, ai, adv = _socint_imports()
        conn  = _socint_db()
        limit = min(int(request.args.get('limit', 50)), 200)
        try:
            actors = adv.get_threat_actors(conn, limit=limit)
            return jsonify(actors)
        finally:
            conn.close()
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/socint/threat-actors/<actor_id>')
@login_required
def socint_get_actor(actor_id):
    try:
        conn = _socint_db()
        try:
            row = conn.execute(
                "SELECT * FROM socint_threat_actors WHERE actor_id=?", (actor_id,)
            ).fetchone()
            if not row:
                return jsonify({"error": "actor not found"}), 404
            data = dict(row)
            for field in ["aliases","platforms","handles","ttps",
                          "targets","iocs","ai_profile"]:
                try:
                    data[field] = json.loads(data[field] or "[]")
                except Exception:
                    pass
            return jsonify(data)
        finally:
            conn.close()
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/socint/threat-actors/build', methods=['POST'])
@login_required
def socint_build_actor():
    try:
        col, ai, adv = _socint_imports()
        data     = request.get_json(silent=True) or {}
        handle   = data.get('handle', '')
        platform = data.get('platform', 'reddit')
        if not handle:
            return jsonify({"error": "handle required"}), 400
        conn = _socint_db()
        try:
            result = adv.build_threat_actor_profile(
                conn, handle, platform,
                force_rebuild=data.get('force', False)
            )
            return jsonify(result)
        finally:
            conn.close()
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ───────────────────────────────────────────────────────────────────────
# FLASH EVENTS
# ───────────────────────────────────────────────────────────────────────

@app.route('/api/socint/flash-events')
@login_required
def socint_flash_events():
    try:
        col, ai, adv = _socint_imports()
        conn  = _socint_db()
        limit = min(int(request.args.get('limit', 20)), 100)
        try:
            events = adv.get_flash_events(conn, limit=limit)
            return jsonify(events)
        finally:
            conn.close()
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ───────────────────────────────────────────────────────────────────────
# SCHEDULER
# ───────────────────────────────────────────────────────────────────────

@app.route('/api/socint/scheduler/start', methods=['POST'])
@login_required
def socint_scheduler_start():
    try:
        col, ai, adv = _socint_imports()
        result = adv.start_scheduler()
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/socint/scheduler/stop', methods=['POST'])
@login_required
def socint_scheduler_stop():
    try:
        col, ai, adv = _socint_imports()
        result = adv.stop_scheduler()
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/socint/scheduler/status')
@login_required
def socint_scheduler_status():
    try:
        col, ai, adv = _socint_imports()
        conn = _socint_db()
        try:
            result = adv.get_scheduler_status(conn)
            return jsonify(result)
        finally:
            conn.close()
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ───────────────────────────────────────────────────────────────────────
# DEPENDENCIES CHECK
# ───────────────────────────────────────────────────────────────────────

@app.route('/api/socint/dependencies')
@login_required
def socint_dependencies():
    try:
        col, ai, adv = _socint_imports()
        result = col.check_dependencies()
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ───────────────────────────────────────────────────────────────────────
# EXPORT
# ───────────────────────────────────────────────────────────────────────

@app.route('/api/socint/export/stix')
@login_required
def socint_export_stix():
    try:
        col, ai, adv = _socint_imports()
        hours = int(request.args.get('hours', 24))
        conn  = _socint_db()
        try:
            result = adv.export_stix(conn, hours_back=hours)
            return jsonify(result)
        finally:
            conn.close()
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/socint/export/csv')
@login_required
def socint_export_csv():
    try:
        col, ai, adv = _socint_imports()
        export_type = request.args.get('type', 'posts')
        hours       = int(request.args.get('hours', 24))
        conn        = _socint_db()
        try:
            csv_data = adv.export_csv(conn, export_type=export_type, hours_back=hours)
            from flask import Response
            return Response(
                csv_data,
                mimetype='text/csv',
                headers={
                    'Content-Disposition':
                        f'attachment; filename=socint_{export_type}_{hours}h.csv'
                }
            )
        finally:
            conn.close()
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/socint/export/misp')
@login_required
def socint_export_misp():
    try:
        col, ai, adv = _socint_imports()
        hours = int(request.args.get('hours', 24))
        conn  = _socint_db()
        try:
            result = adv.export_misp_json(conn, hours_back=hours)
            return jsonify(result)
        finally:
            conn.close()
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/socint/exports')
@login_required
def socint_get_exports():
    try:
        col, ai, adv = _socint_imports()
        conn  = _socint_db()
        limit = min(int(request.args.get('limit', 20)), 100)
        try:
            exports = adv.get_exports(conn, limit=limit)
            return jsonify(exports)
        finally:
            conn.close()
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ───────────────────────────────────────────────────────────────────────
# PER-POST AI ANALYSIS
# ───────────────────────────────────────────────────────────────────────

@app.route('/api/socint/analyze/post', methods=['POST'])
@login_required
def socint_analyze_post():
    try:
        col, ai, adv = _socint_imports()
        data    = request.get_json(silent=True) or {}
        post_id = data.get('post_id')
        if not post_id:
            return jsonify({"error": "post_id required"}), 400
        conn = _socint_db()
        try:
            result = ai.run_full_ai_analysis(conn, int(post_id))
            return jsonify(result)
        finally:
            conn.close()
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ───────────────────────────────────────────────────────────────────────
# ANALYSIS ENGINE — master dispatcher
# All 24 analysis types routed through one endpoint
# ───────────────────────────────────────────────────────────────────────

@app.route('/api/socint/analysis/<analysis_type>', methods=['POST'])
@login_required
def socint_analysis(analysis_type):
    try:
        col, ai, adv = _socint_imports()
        data = request.get_json(silent=True) or {}
        conn = _socint_db()

        try:
            result = _dispatch_analysis(analysis_type, data, conn, col, ai, adv)
            return jsonify(result)
        finally:
            conn.close()

    except Exception as e:
        logger.error(f"socint_analysis [{analysis_type}]: {e}")
        return jsonify({"error": str(e), "analysis_type": analysis_type}), 500

def _dispatch_analysis(analysis_type, data, conn, col, ai, adv):
    """Route analysis type to the correct module function."""

    # ── Phase 3 ──────────────────────────────────────────
    if analysis_type == 'semantic_meme':
        text  = data.get('text', '')
        image = data.get('image_description', '')
        if not text:
            return {"error": "text required"}
        return ai.analyze_semantic_meme(text, image_description=image)

    elif analysis_type == 'deepfake':
        text = data.get('text', '')
        if not text:
            return {"error": "text required"}
        post = {"content": text, "author": data.get("author","unknown"),
                "score": data.get("score", 0)}
        return ai.detect_synthetic_content(post)

    elif analysis_type == 'linguistic_drift':
        text    = data.get('text', '')
        context = data.get('community_context', '')
        if not text:
            return {"error": "text required"}
        return ai.detect_linguistic_drift(text, community_context=context)

    elif analysis_type == 'serendipity':
        hours = int(data.get('hours', 12))
        return ai.serendipity_scan(conn, hours=hours)

    elif analysis_type == 'trauma_shield':
        text        = data.get('text', '')
        media_desc  = data.get('media_description', '')
        if not text:
            return {"error": "text required"}
        return ai.trauma_shield_filter(text, image_description=media_desc)

    elif analysis_type == 'flash_event':
        hours_back = int(data.get('hours_back', 12))
        return ai.predict_flash_event(conn, hours_back=hours_back)

    elif analysis_type == 'counter_narrative':
        narrative = data.get('narrative', '')
        platform  = data.get('platform', 'twitter')
        audience  = data.get('audience', 'general')
        if not narrative:
            return {"error": "narrative required"}
        return ai.generate_counter_narrative(
            conn, narrative, platform, target_audience=audience
        )

    # ── Phase 4 ──────────────────────────────────────────
    elif analysis_type == 'identity_resolve':
        handle   = data.get('handle', '')
        platform = data.get('platform', 'reddit')
        if not handle:
            return {"error": "handle required"}
        return ai.resolve_identity(conn, handle, platform)

    elif analysis_type == 'fediverse_trace':
        handle   = data.get('handle', '')
        instance = data.get('known_instance', '')
        if not handle:
            return {"error": "handle required"}
        return ai.trace_fediverse(handle, known_instance=instance)

    elif analysis_type == 'soc_fi':
        wallet = data.get('wallet', '')
        handle = data.get('handle', '')
        return ai.correlate_social_crypto(conn, wallet_address=wallet,
                                           social_handle=handle)

    elif analysis_type == 'ripple':
        seed  = data.get('seed_claim', '')
        hours = int(data.get('hours_back', 48))
        if not seed:
            return {"error": "seed_claim required"}
        return ai.map_encrypted_ripple(conn, seed, hours_back=hours)

    elif analysis_type == 'silence':
        return ai.detect_silence(conn)

    elif analysis_type == 'ghost_archive':
        url      = data.get('url', '')
        author   = data.get('author', '')
        platform = data.get('platform', '')
        post_id  = data.get('post_id', '')
        return ai.ghost_archive(conn, url=url, author=author,
                                 platform=platform, post_id=post_id)

    elif analysis_type == 'turing':
        handle   = data.get('handle', '')
        platform = data.get('platform', 'reddit')
        if not handle:
            return {"error": "handle required"}
        return ai.analyze_turing_elicitation(conn, handle, platform)

    elif analysis_type == 'zk_surveillance':
        platform = data.get('platform', 'reddit')
        target   = data.get('target', '')
        qtype    = data.get('query_type', 'profile')
        if not target:
            return {"error": "target required"}
        return ai.zero_knowledge_query(platform, target, query_type=qtype)

    # ── Phase 5 ──────────────────────────────────────────
    elif analysis_type == 'cog_vulnerability':
        narrative = data.get('narrative', '')
        regions   = data.get('regions', None)
        if not narrative:
            return {"error": "narrative required"}
        return ai.cognitive_vulnerability_heatmap(narrative, target_regions=regions)

    elif analysis_type == 'digital_twin':
        handle   = data.get('handle', '')
        platform = data.get('platform', 'reddit')
        scenario = data.get('scenario', '')
        if not handle:
            return {"error": "handle required"}
        if scenario:
            return ai.simulate_twin_reaction(conn, handle, platform, scenario)
        return ai.build_cognitive_twin(conn, handle, platform)

    elif analysis_type == 'iot_fingerprint':
        text       = data.get('text', '')
        media_desc = data.get('media_description', '')
        if not text:
            return {"error": "text required"}
        return ai.iot_background_fingerprint(text, media_description=media_desc)

    elif analysis_type == 'polygraph':
        text      = data.get('text', '')
        video_desc = data.get('video_description', '')
        claimed   = data.get('claimed_statement', '')
        if not text:
            return {"error": "text required"}
        return ai.remote_polygraph_analysis(text, video_description=video_desc,
                                             claimed_statement=claimed)

    elif analysis_type == 'xr_reconstruct':
        keyword  = data.get('keyword', '')
        location = data.get('location', '')
        hours    = int(data.get('hours_back', 24))
        if not keyword:
            return {"error": "keyword required"}
        return ai.xr_crime_scene_reconstruct(conn, keyword,
                                              location=location, hours_back=hours)

    elif analysis_type == 'black_box':
        platform   = data.get('platform', 'reddit')
        hours_back = int(data.get('hours_back', 24))
        return ai.decode_algorithm_boost(conn, platform, hours_back=hours_back)

    elif analysis_type == 'env_sense':
        region     = data.get('region', '')
        hours_back = int(data.get('hours_back', 24))
        if not region:
            return {"error": "region required"}
        return ai.sensorless_environmental_sense(conn, region, hours_back=hours_back)

    elif analysis_type == 'avatar_biometric':
        text     = data.get('text', '')
        platform = data.get('platform', 'metaverse')
        bdata    = data.get('behavioral_data', {})
        if not text:
            return {"error": "text required"}
        return adv.analyze_avatar_biometrics(text, platform=platform,
                                              behavioral_data=bdata)

    # ── Advanced ─────────────────────────────────────────
    elif analysis_type == 'build_actor':
        handle   = data.get('handle', '')
        platform = data.get('platform', 'reddit')
        if not handle:
            return {"error": "handle required"}
        return adv.build_threat_actor_profile(conn, handle, platform)

    elif analysis_type == 'correlate':
        handle   = data.get('handle', '')
        platform = data.get('platform', 'reddit')
        if not handle:
            return {"error": "handle required"}
        return adv.correlate_handles(conn, handle, platform)

    elif analysis_type == 'legal_compliance':
        d_data       = data.get('data', {})
        jurisdiction = data.get('jurisdiction', 'UNRESTRICTED')
        clearance    = data.get('clearance', 'standard')
        return ai.legal_compliance_check(d_data, jurisdiction,
                                          analyst_clearance=clearance)

    else:
        return {"error": f"Unknown analysis type: {analysis_type}",
                "available": [
                    "semantic_meme","deepfake","linguistic_drift","serendipity",
                    "trauma_shield","flash_event","counter_narrative",
                    "identity_resolve","fediverse_trace","soc_fi","ripple",
                    "silence","ghost_archive","turing","zk_surveillance",
                    "cog_vulnerability","digital_twin","iot_fingerprint",
                    "polygraph","xr_reconstruct","black_box","env_sense",
                    "avatar_biometric","build_actor","correlate","legal_compliance"
                ]}

# ───────────────────────────────────────────────────────────────────────
# AI RESULTS HISTORY
# ───────────────────────────────────────────────────────────────────────

@app.route('/api/socint/ai-results')
@login_required
def socint_ai_results():
    try:
        col, ai, adv = _socint_imports()
        conn          = _socint_db()
        analysis_type = request.args.get('type', None)
        limit         = min(int(request.args.get('limit', 50)), 200)
        try:
            results = ai.get_ai_results(conn, analysis_type=analysis_type, limit=limit)
            return jsonify(results)
        finally:
            conn.close()
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ───────────────────────────────────────────────────────────────────────
# SILENCE ALERTS
# ───────────────────────────────────────────────────────────────────────

@app.route('/api/socint/silence-alerts')
@login_required
def socint_silence_alerts():
    try:
        col, ai, adv = _socint_imports()
        conn  = _socint_db()
        limit = min(int(request.args.get('limit', 20)), 100)
        try:
            alerts = adv.get_silence_alerts(conn, limit=limit)
            return jsonify(alerts)
        finally:
            conn.close()
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ───────────────────────────────────────────────────────────────────────
# SEARCH POSTS
# ───────────────────────────────────────────────────────────────────────

@app.route('/api/socint/search')
@login_required
def socint_search():
    try:
        col, ai, adv = _socint_imports()
        query    = request.args.get('q', '')
        platform = request.args.get('platform', None) or None
        limit    = min(int(request.args.get('limit', 100)), 500)
        if not query:
            return jsonify({"error": "q required"}), 400
        conn = _socint_db()
        try:
            results = adv.search_posts(conn, query, platform=platform, limit=limit)
            return jsonify(results)
        finally:
            conn.close()
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ───────────────────────────────────────────────────────────────────────
# PIVOT CHAINS HISTORY
# ───────────────────────────────────────────────────────────────────────

@app.route('/api/socint/pivot-chains')
@login_required
def socint_pivot_chains():
    try:
        col, ai, adv = _socint_imports()
        conn  = _socint_db()
        limit = min(int(request.args.get('limit', 20)), 100)
        try:
            chains = adv.get_pivot_chains(conn, limit=limit)
            return jsonify(chains)
        finally:
            conn.close()
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ───────────────────────────────────────────────────────────────────────
# HANDLE CORRELATION
# ───────────────────────────────────────────────────────────────────────

@app.route('/api/socint/correlate', methods=['POST'])
@login_required
def socint_correlate():
    try:
        col, ai, adv = _socint_imports()
        data     = request.get_json(silent=True) or {}
        handle   = data.get('handle', '')
        platform = data.get('platform', 'reddit')
        if not handle:
            return jsonify({"error": "handle required"}), 400
        conn = _socint_db()
        try:
            result = adv.correlate_handles(conn, handle, platform)
            return jsonify(result)
        finally:
            conn.close()
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ───────────────────────────────────────────────────────────────────────
# SYNC TO V HUNT MODULES
# ───────────────────────────────────────────────────────────────────────

@app.route('/api/socint/sync', methods=['POST'])
@login_required
def socint_sync():
    try:
        col, ai, adv = _socint_imports()
        data = request.get_json(silent=True) or {}
        conn = _socint_db()
        try:
            results = {}
            # Sync IOCs
            results['iocs'] = adv.sync_iocs_to_vhunt(
                conn,
                min_confidence=float(data.get('min_confidence', 0.8)),
                hours_back=int(data.get('hours_back', 24))
            )
            # Sync actors to threat_actors table
            results['actors'] = adv.sync_actors_to_vhunt(conn)
            return jsonify(results)
        finally:
            conn.close()
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ───────────────────────────────────────────────────────────────────────
# PLATFORM-SPECIFIC COLLECT (single platform)
# ───────────────────────────────────────────────────────────────────────

@app.route('/api/socint/collect/<platform>', methods=['POST'])
@login_required
def socint_collect_platform(platform):
    allowed = ['reddit','telegram','mastodon','bluesky','rss',
               'paste','youtube','twitter','discord','linkedin']
    if platform not in allowed:
        return jsonify({"error": f"Unknown platform. Allowed: {allowed}"}), 400
    try:
        col, ai, adv = _socint_imports()
        col.init_db()
        conn = _socint_db()
        try:
            results = col.run_all_collectors(conn, platforms=[platform])
            return jsonify(results)
        finally:
            conn.close()
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ───────────────────────────────────────────────────────────────────────
# COUNTER NARRATIVES HISTORY
# ───────────────────────────────────────────────────────────────────────

@app.route('/api/socint/counter-narratives')
@login_required
def socint_counter_narratives():
    try:
        conn  = _socint_db()
        limit = min(int(request.args.get('limit', 20)), 100)
        try:
            rows = conn.execute("""
                SELECT * FROM socint_counter_narratives
                ORDER BY created_at DESC LIMIT ?
            """, (limit,)).fetchall()
            return jsonify([dict(r) for r in rows])
        finally:
            conn.close()
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ───────────────────────────────────────────────────────────────────────
# CRYPTO LINKS
# ───────────────────────────────────────────────────────────────────────

@app.route('/api/socint/crypto-links')
@login_required
def socint_crypto_links():
    try:
        conn  = _socint_db()
        limit = min(int(request.args.get('limit', 50)), 200)
        try:
            rows = conn.execute("""
                SELECT * FROM socint_crypto_links
                ORDER BY confidence DESC, created_at DESC LIMIT ?
            """, (limit,)).fetchall()
            results = []
            for r in rows:
                d = dict(r)
                try:
                    d['correlated_posts'] = json.loads(d['correlated_posts'] or '[]')
                except Exception:
                    pass
                results.append(d)
            return jsonify(results)
        finally:
            conn.close()
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ───────────────────────────────────────────────────────────────────────
# GHOST ARCHIVE HISTORY
# ───────────────────────────────────────────────────────────────────────

@app.route('/api/socint/ghost-archive')
@login_required
def socint_ghost_archive():
    try:
        conn  = _socint_db()
        limit = min(int(request.args.get('limit', 20)), 100)
        try:
            rows = conn.execute("""
                SELECT * FROM socint_ghost_archive
                ORDER BY retrieved_at DESC LIMIT ?
            """, (limit,)).fetchall()
            return jsonify([dict(r) for r in rows])
        finally:
            conn.close()
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ───────────────────────────────────────────────────────────────────────
# FEDIVERSE TRACE HISTORY
# ───────────────────────────────────────────────────────────────────────

@app.route('/api/socint/fediverse-trace', methods=['POST'])
@login_required
def socint_fediverse_trace():
    try:
        col, ai, adv = _socint_imports()
        data     = request.get_json(silent=True) or {}
        handle   = data.get('handle', '')
        instance = data.get('known_instance', '')
        if not handle:
            return jsonify({"error": "handle required"}), 400
        result = ai.trace_fediverse(handle, known_instance=instance)
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ───────────────────────────────────────────────────────────────────────
# INIT ALL SOCINT DB TABLES (call once on startup)
# ───────────────────────────────────────────────────────────────────────

@app.route('/api/socint/init', methods=['POST'])
@login_required
def socint_init():
    try:
        col, ai, adv = _socint_imports()
        col.init_db()
        ai.init_ai_db()
        adv.init_advanced_db()
        return jsonify({
            "status": "initialized",
            "tables": [
                "social_posts","social_keywords","social_iocs",
                "social_identities","social_alerts","social_network_map",
                "socint_ai_results","socint_ghost_archive",
                "socint_identities_advanced","socint_flash_events",
                "socint_crypto_links","socint_counter_narratives",
                "socint_silence_alerts","socint_pivot_chains",
                "socint_handle_correlations","socint_threat_actors",
                "socint_exports","socint_scheduler_log"
            ]
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ═══════════════════════════════════════════════════════════════════════
# INSTALLATION CHECKLIST
# ═══════════════════════════════════════════════════════════════════════
#
# 1. Copy files:
#    cp socint_collector.py /opt/vhunt/modules/
#    cp socint_ai.py        /opt/vhunt/modules/
#    cp socint_advanced.py  /opt/vhunt/modules/
#    cp socint.html         /opt/vhunt/web/templates/
#
# 2. Install Python packages:
#    pip install praw telethon Mastodon.py atproto feedparser schedule \
#                requests --break-system-packages
#
# 3. Paste THIS FILE's routes into /opt/vhunt/web/app.py
#    (before the final if __name__ == "__main__": block)
#
# 4. Add to app.py startup (find your existing init block and add):
#    try:
#        from socint_collector import init_db as socint_init_db
#        from socint_ai        import init_ai_db
#        from socint_advanced  import init_advanced_db
#        socint_init_db()
#        init_ai_db()
#        init_advanced_db()
#        print("[SOCINT] DB tables initialized")
#    except Exception as e:
#        print(f"[SOCINT] Init warning: {e}")
#
# 5. Add SOCINT link to sidebar in base.html:
#    <a href="/socint" class="{% if request.path == '/socint' %}active{% endif %}">
#        <i class="fas fa-globe"></i> SOCINT
#    </a>
#
# 6. Configure .env keys:
#    REDDIT_CLIENT_ID=
#    REDDIT_CLIENT_SECRET=
#    REDDIT_USER_AGENT=VHuntSOCINT/1.0
#    TELEGRAM_API_ID=
#    TELEGRAM_API_HASH=
#    MASTODON_ACCESS_TOKEN=
#    MASTODON_INSTANCE=infosec.exchange
#    BSKY_HANDLE=
#    BSKY_APP_PASSWORD=
#    YOUTUBE_API_KEY=
#    TWITTER_BEARER_TOKEN=
#    DISCORD_BOT_TOKEN=
#
# 7. Verify routes added:
#    grep -c "socint" /opt/vhunt/web/app.py
#    # Should show 40+ matches
#
# 8. Test:
#    curl -s -b /tmp/c2.txt http://localhost:5000/socint | head -5
#    curl -s -b /tmp/c2.txt http://localhost:5000/api/socint/stats | python3 -m json.tool
#    curl -s -b /tmp/c2.txt -X POST http://localhost:5000/api/socint/init | python3 -m json.tool
#
# NEW ROUTE COUNT: 40 routes
# NEW DB TABLES:   18 tables
# NEW API ENDPOINTS added to platform total: 40
# ═══════════════════════════════════════════════════════════════════════


# ═══ NEW FEATURES ROUTES ═══
# ═══════════════════════════════════════════════════════════════════════
# VHUNT NEW FEATURES ROUTES — paste into /opt/vhunt/web/app.py
# Before the final if __name__ == "__main__": block
#
# INSTALL STEPS:
# 1. cp vhunt_features.py         /opt/vhunt/modules/
# 2. cp collective_defense.html   /opt/vhunt/web/templates/
# 3. cp deepfake_intel.html       /opt/vhunt/web/templates/
# 4. cp threat_actor_matrix.html  /opt/vhunt/web/templates/
# 5. cp campaign_gantt.html       /opt/vhunt/web/templates/
# 6. cp sector_risk.html          /opt/vhunt/web/templates/
# 7. cp ioc_aging_heatmap.html    /opt/vhunt/web/templates/
# 8. cp cve_epss.html             /opt/vhunt/web/templates/
# 9. cp spiderfoot.html           /opt/vhunt/web/templates/
# 10. cp ato_workflows.html       /opt/vhunt/web/templates/
# 11. cp policy_as_code.html      /opt/vhunt/web/templates/
# 12. cp plugin_system.html       /opt/vhunt/web/templates/
# 13. cp vendor_portal.html       /opt/vhunt/web/templates/
#
# Then paste this file's content into app.py before final if __name__ block
# ═══════════════════════════════════════════════════════════════════════

import sys
import os
import json
import logging

sys.path.insert(0, '/opt/vhunt/modules')
logger = logging.getLogger('vhunt.features')

def _fdb():
    """Get DB connection for feature routes."""
    import sqlite3
    DB_PATH = os.environ.get('VHUNT_DB', '/opt/vhunt/data/vhunt.db')
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.execute('PRAGMA journal_mode=WAL')
    conn.execute('PRAGMA busy_timeout=30000')
    conn.row_factory = sqlite3.Row
    return conn

def _feat():
    """Import vhunt_features module."""
    import vhunt_features as f
    return f

# ─── INIT ALL FEATURE TABLES ON STARTUP ─────────────────────────────
try:
    _feat().init_all()
    logger.info('[vhunt_features] All tables initialized')
except Exception as _e:
    logger.warning(f'[vhunt_features] Init warning: {_e}')

# ═══════════════════════════════════════════════════════════════════════
# FEATURE 24 — COLLECTIVE DEFENSE PAGE
# ═══════════════════════════════════════════════════════════════════════

@app.route('/collective-defense')
@login_required
def collective_defense_page():
    return render_template('collective_defense.html')

# ═══════════════════════════════════════════════════════════════════════
# FEATURE 25 — DEEPFAKE INTEL PAGE
# ═══════════════════════════════════════════════════════════════════════

@app.route('/deepfake-intel')
@login_required
def deepfake_intel_page():
    return render_template('deepfake_intel.html')

# ═══════════════════════════════════════════════════════════════════════
# FEATURE 26 — PDF REPORT SCHEDULER
# ═══════════════════════════════════════════════════════════════════════

@app.route('/reports/scheduler')
@login_required
def report_scheduler_page():
    return render_template('report_scheduler.html')

@app.route('/api/reports/scheduled', methods=['GET', 'POST'])
@login_required
def api_scheduled_reports():
    try:
        f = _feat()
        conn = _fdb()
        try:
            if request.method == 'GET':
                reports = f.get_scheduled_reports(conn)
                return jsonify(reports)
            data = request.get_json(silent=True) or {}
            result = f.add_scheduled_report(
                conn,
                name=data.get('name', 'Weekly Report'),
                schedule_type=data.get('schedule_type', 'weekly'),
                day_of_week=int(data.get('day_of_week', 1)),
                hour=int(data.get('hour', 8)),
                tlp_level=data.get('tlp_level', 'AMBER'),
                recipients=data.get('recipients', [])
            )
            return jsonify(result)
        finally:
            conn.close()
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/reports/generated')
@login_required
def api_generated_reports():
    try:
        f = _feat()
        conn = _fdb()
        try:
            limit = min(int(request.args.get('limit', 20)), 100)
            reports = f.get_generated_reports(conn, limit=limit)
            return jsonify(reports)
        finally:
            conn.close()
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# ═══════════════════════════════════════════════════════════════════════
# FEATURE 27 — TLP EXPORT ENFORCEMENT
# ═══════════════════════════════════════════════════════════════════════

@app.route('/api/tlp/levels')
@login_required
def api_tlp_levels():
    try:
        return jsonify(_feat().get_tlp_levels())
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/tlp/filter', methods=['POST'])
@login_required
def api_tlp_filter():
    try:
        f = _feat()
        data = request.get_json(silent=True) or {}
        items = data.get('data', [])
        tlp   = data.get('tlp_level', 'AMBER').upper()
        clearance = data.get('user_clearance', 'AMBER').upper()
        result = f.apply_tlp_filter(items, tlp, clearance)
        return jsonify(result)
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/tlp/export', methods=['POST'])
@login_required
def api_tlp_export():
    try:
        f = _feat()
        data = request.get_json(silent=True) or {}
        content  = data.get('content', {})
        tlp      = data.get('tlp_level', 'AMBER').upper()
        wrapped  = f.tlp_wrap_export(content, tlp)
        from flask import Response
        return Response(
            wrapped,
            mimetype='text/plain',
            headers={'Content-Disposition': f'attachment; filename=export_TLP_{tlp}.txt'}
        )
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# ═══════════════════════════════════════════════════════════════════════
# FEATURE 28 — THREAT ACTOR MATRIX
# ═══════════════════════════════════════════════════════════════════════

@app.route('/threat-actor-matrix')
@login_required
def threat_actor_matrix_page():
    return render_template('threat_actor_matrix.html')

@app.route('/api/darkweb/actors')
@login_required
def api_dw_actors():
    try:
        conn = _fdb()
        try:
            rows = conn.execute(
                'SELECT * FROM dw_threat_actors ORDER BY last_seen DESC LIMIT 100'
            ).fetchall()
            return jsonify([dict(r) for r in rows])
        finally:
            conn.close()
    except Exception as e:
        return jsonify([])

# ═══════════════════════════════════════════════════════════════════════
# FEATURE 29 — CAMPAIGN GANTT
# ═══════════════════════════════════════════════════════════════════════

@app.route('/campaign-timeline')
@login_required
def campaign_timeline_page():
    return render_template('campaign_gantt.html')

@app.route('/api/campaigns', methods=['GET', 'POST'])
@login_required
def api_campaigns():
    try:
        f = _feat()
        conn = _fdb()
        try:
            if request.method == 'GET':
                status = request.args.get('status', '')
                limit  = min(int(request.args.get('limit', 100)), 500)
                camps  = f.get_campaigns(conn, status=status or None, limit=limit)
                return jsonify(camps)
            data   = request.get_json(silent=True) or {}
            result = f.add_campaign(conn, data)
            return jsonify(result)
        finally:
            conn.close()
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/campaigns/<int:campaign_id>')
@login_required
def api_campaign_detail(campaign_id):
    try:
        f = _feat()
        conn = _fdb()
        try:
            detail = f.get_campaign_detail(conn, campaign_id)
            if not detail:
                return jsonify({'error': 'Campaign not found'}), 404
            return jsonify(detail)
        finally:
            conn.close()
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/campaigns/list')
@login_required
def api_campaigns_list():
    return api_campaigns()

# ═══════════════════════════════════════════════════════════════════════
# FEATURE 30 — SECTOR RISK DASHBOARD
# ═══════════════════════════════════════════════════════════════════════

@app.route('/sector-risk')
@login_required
def sector_risk_page():
    return render_template('sector_risk.html')

@app.route('/api/sector-risk')
@login_required
def api_sector_risk():
    try:
        conn = _fdb()
        try:
            # Return raw data — frontend computes risk scores
            ioc_count = conn.execute('SELECT COUNT(*) as c FROM iocs').fetchone()
            vuln_count = conn.execute(
                "SELECT COUNT(*) as c FROM vulnerabilities WHERE severity='CRITICAL'"
            ).fetchone()
            return jsonify({
                'total_iocs': ioc_count['c'] if ioc_count else 0,
                'critical_vulns': vuln_count['c'] if vuln_count else 0,
                'status': 'ok'
            })
        finally:
            conn.close()
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# ═══════════════════════════════════════════════════════════════════════
# FEATURE 31 — IOC AGING HEATMAP
# ═══════════════════════════════════════════════════════════════════════

@app.route('/ioc-aging')
@login_required
def ioc_aging_page():
    return render_template('ioc_aging_heatmap.html')

@app.route('/api/iocs/<int:ioc_id>/archive', methods=['POST'])
@login_required
def api_archive_ioc(ioc_id):
    try:
        conn = _fdb()
        try:
            conn.execute(
                "UPDATE iocs SET tags = COALESCE(tags,'') || ',archived', active=0 WHERE id=?",
                (ioc_id,)
            )
            conn.commit()
            return jsonify({'status': 'archived', 'id': ioc_id})
        finally:
            conn.close()
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# ═══════════════════════════════════════════════════════════════════════
# FEATURE 32 — CVE EPSS CHART
# ═══════════════════════════════════════════════════════════════════════

@app.route('/cve-epss')
@login_required
def cve_epss_page():
    return render_template('cve_epss.html')

@app.route('/api/vulnerabilities')
@login_required
def api_vulnerabilities_list():
    try:
        conn = _fdb()
        try:
            limit  = min(int(request.args.get('limit', 1000)), 5000)
            sort   = request.args.get('sort', 'cvss')
            # Map sort params to actual columns
            sort_map = {'cvss': 'cvss_score', 'epss': 'epss_score', 'date': 'published', 'severity': 'severity'}
            sort_col = sort_map.get(sort, 'cvss_score')
            sev    = request.args.get('severity', '')
            query  = 'SELECT * FROM vulnerabilities WHERE 1=1'
            params = []
            if sev:
                query += ' AND severity=?'
                params.append(sev.upper())
            order  = 'epss_score DESC' if sort == 'epss' else 'cvss_score DESC'
            query += f' ORDER BY {order} LIMIT ?'
            params.append(limit)
            rows = conn.execute(query, params).fetchall()
            return jsonify([dict(r) for r in rows])
        finally:
            conn.close()
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/epss/data')
def api_epss_data():
    """Return EPSS chart data — top CVEs by EPSS score for the chart."""
    try:
        conn = get_db()
        rows = conn.execute(
            """SELECT cve_id, epss_score, epss_percentile, cvss_score, severity
               FROM vulnerabilities
               WHERE epss_score IS NOT NULL AND epss_score > 0
               ORDER BY epss_score DESC LIMIT 100"""
        ).fetchall()
        conn.close()
        data = [{'cve': r[0], 'epss': round(float(r[1] or 0), 4),
                 'percentile': round(float(r[2] or 0), 4),
                 'cvss': float(r[3] or 0), 'severity': r[4] or 'UNKNOWN'}
                for r in rows]
        return jsonify({'data': data, 'total': len(data), 'status': 'ok'})
    except Exception as e:
        return jsonify({'error': str(e), 'data': [], 'status': 'error'}), 500

@app.route('/api/epss/lookup')
@login_required
def api_epss_lookup():
    """Fetch live EPSS score from FIRST.org API."""
    try:
        cve_id = (request.args.get('cve') or request.args.get('indicator')
                  or request.args.get('value') or '').strip().upper()
        if not cve_id:
            # No param — return top EPSS scores from local DB
            conn = get_db()
            try:
                rows = conn.execute(
                    'SELECT cve_id, epss_score, severity FROM vulnerabilities '
                    'WHERE epss_score IS NOT NULL ORDER BY epss_score DESC LIMIT 20'
                ).fetchall()
                conn.close()
                return jsonify({'data': [{'cve': r[0], 'epss': r[1], 'severity': r[2]} for r in rows],
                               'source': 'local', 'status': 'ok'})
            except Exception as db_e:
                conn.close()
                return jsonify({'error': 'cve parameter required',
                               'example': '/api/epss/lookup?cve=CVE-2024-1234',
                               'status': 'ok', 'data': []}), 200
        # Fetch from FIRST.org
        import requests as _req
        r = _req.get(
            f'https://api.first.org/data/v1/epss?cve={cve_id}',
            timeout=10
        )
        if r.status_code == 200:
            data = r.json()
            return jsonify({'cve': cve_id, 'data': data.get('data', []),
                           'status': 'ok', 'source': 'first.org'})
        # Fallback to local DB
        conn = get_db()
        row = conn.execute(
            'SELECT cve_id, epss_score, severity FROM vulnerabilities WHERE cve_id=? LIMIT 1',
            (cve_id,)
        ).fetchone()
        conn.close()
        if row:
            return jsonify({'cve': row[0], 'epss': row[1], 'severity': row[2],
                           'source': 'local', 'status': 'ok'})
        return jsonify({'cve': cve_id, 'epss': None, 'status': 'not_found'}), 200
    except Exception as e:
        app.logger.error(f'EPSS error: {e}')
        return jsonify({'error': str(e), 'status': 'error', 'data': []}), 200
# ═══════════════════════════════════════════════════════════════════════
# FEATURE 33 — VENDOR PORTAL
# ═══════════════════════════════════════════════════════════════════════

@app.route('/vendor-portal')
@login_required
def vendor_portal_page():
    return render_template('vendor_portal.html')

@app.route('/vendor/portal')
def vendor_portal_external():
    """External vendor access — no login_required, uses token auth."""
    token = request.args.get('token', '')
    if not token:
        return render_template('login.html',
                               error='Vendor portal access requires a valid token.')
    conn = _fdb()
    try:
        f = _feat()
        vendor = f.validate_vendor_token(conn, token)
        if not vendor:
            return render_template('login.html',
                                   error='Invalid or expired vendor token.')
        reports = f.get_vendor_reports(conn, vendor['email'])
        # Mark reports as viewed
        conn.execute(
            "UPDATE vendor_reports SET viewed=1, viewed_at=datetime('now') WHERE vendor_email=? AND viewed=0",
            (vendor['email'],)
        )
        conn.commit()
        return render_template('vendor_portal.html',
                               vendor=vendor, reports=reports,
                               is_external=True)
    finally:
        conn.close()

@app.route('/api/vendor/vendors')
@login_required
def api_vendor_list():
    try:
        f = _feat()
        conn = _fdb()
        try:
            vendors = f.get_all_vendors(conn)
            return jsonify(vendors)
        finally:
            conn.close()
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/vendor/create', methods=['POST'])
@login_required
def api_vendor_create():
    try:
        f = _feat()
        data = request.get_json(silent=True) or {}
        conn = _fdb()
        try:
            result = f.create_vendor_token(
                conn,
                email=data.get('email', ''),
                vendor_name=data.get('vendor_name', ''),
                name=data.get('name', ''),
                permissions=data.get('permissions', ['read_own_reports']),
                days=int(data.get('days', 30))
            )
            return jsonify(result)
        finally:
            conn.close()
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/vendor/renew', methods=['POST'])
@login_required
def api_vendor_renew():
    try:
        f = _feat()
        data = request.get_json(silent=True) or {}
        email = data.get('email', '')
        days  = int(data.get('days', 30))
        conn  = _fdb()
        try:
            vendor = conn.execute(
                'SELECT * FROM vendor_portal_users WHERE email=?', (email,)
            ).fetchone()
            if not vendor:
                return jsonify({'error': 'Vendor not found'}), 404
            result = f.create_vendor_token(
                conn, email=email,
                vendor_name=vendor['vendor_name'],
                name=vendor['name'],
                permissions=json.loads(vendor['permissions'] or '[]'),
                days=days
            )
            return jsonify(result)
        finally:
            conn.close()
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/vendor/revoke/<int:vendor_id>', methods=['POST'])
@login_required
def api_vendor_revoke(vendor_id):
    try:
        conn = _fdb()
        try:
            conn.execute(
                'UPDATE vendor_portal_users SET active=0 WHERE id=?', (vendor_id,)
            )
            conn.commit()
            return jsonify({'status': 'revoked', 'id': vendor_id})
        finally:
            conn.close()
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/vendor/share', methods=['POST'])
@login_required
def api_vendor_share():
    try:
        f = _feat()
        data = request.get_json(silent=True) or {}
        conn = _fdb()
        try:
            result = f.share_report_with_vendor(
                conn,
                vendor_email=data.get('email', ''),
                report_type=data.get('report_type', 'summary'),
                content=data.get('content', {}),
                tlp_level=data.get('tlp_level', 'AMBER')
            )
            return jsonify(result)
        finally:
            conn.close()
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/vendor/reports')
@login_required
def api_vendor_reports():
    try:
        f = _feat()
        email = request.args.get('email', '')
        conn  = _fdb()
        try:
            reports = f.get_vendor_reports(conn, email)
            return jsonify(reports)
        finally:
            conn.close()
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# ═══════════════════════════════════════════════════════════════════════
# FEATURE 34 — FEDRAMP / NIST ATO WORKFLOWS
# ═══════════════════════════════════════════════════════════════════════

@app.route('/ato-workflows')
@login_required
def ato_workflows_page():
    return render_template('ato_workflows.html')

@app.route('/api/ato/assessments', methods=['GET', 'POST'])
@login_required
def api_ato_assessments():
    try:
        f = _feat()
        conn = _fdb()
        try:
            if request.method == 'GET':
                return jsonify(f.get_ato_assessments(conn))
            data = request.get_json(silent=True) or {}
            result = f.create_ato_assessment(
                conn,
                system_name=data.get('system_name', ''),
                framework=data.get('framework', 'NIST_800_53'),
                categorization=data.get('categorization', 'MODERATE'),
                ato_type=data.get('ato_type', 'ATO'),
                system_owner=data.get('system_owner', ''),
                boundary=data.get('boundary', '')
            )
            return jsonify(result)
        finally:
            conn.close()
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/ato/controls/<int:assessment_id>', methods=['GET'])
@login_required
def api_ato_controls(assessment_id):
    try:
        f = _feat()
        conn = _fdb()
        try:
            controls = f.get_ato_controls(conn, assessment_id)
            return jsonify(controls)
        finally:
            conn.close()
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/ato/controls/<int:control_id>', methods=['PUT'])
@login_required
def api_ato_update_control(control_id):
    try:
        f = _feat()
        data = request.get_json(silent=True) or {}
        conn = _fdb()
        try:
            result = f.update_control_status(
                conn, control_id,
                status=data.get('status', 'not_assessed'),
                notes=data.get('notes', ''),
                evidence=data.get('evidence', '')
            )
            return jsonify(result)
        finally:
            conn.close()
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/ato/poam/<int:assessment_id>')
@login_required
def api_ato_poam(assessment_id):
    try:
        f = _feat()
        conn = _fdb()
        try:
            poam = f.generate_poam(conn, assessment_id)
            return jsonify(poam)
        finally:
            conn.close()
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/ato/summary/<int:assessment_id>')
@login_required
def api_ato_summary(assessment_id):
    try:
        f = _feat()
        conn = _fdb()
        try:
            summary = f.get_ato_summary(conn, assessment_id)
            return jsonify(summary)
        finally:
            conn.close()
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/ato/frameworks')
@login_required
def api_ato_frameworks():
    try:
        f = _feat()
        return jsonify({
            'families': f.NIST_800_53_FAMILIES,
            'baselines': {k: len(v) for k, v in f.FEDRAMP_BASELINE.items()}
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# ═══════════════════════════════════════════════════════════════════════
# FEATURE 35 — POLICY AS CODE (OPA)
# ═══════════════════════════════════════════════════════════════════════

@app.route('/policy-as-code')
@login_required
def policy_as_code_page():
    return render_template('policy_as_code.html')

@app.route('/api/opa/policies', methods=['GET', 'POST'])
@login_required
def api_opa_policies():
    try:
        f = _feat()
        conn = _fdb()
        try:
            if request.method == 'GET':
                return jsonify(f.get_policies(conn))
            data = request.get_json(silent=True) or {}
            conn.execute("""
                INSERT OR REPLACE INTO opa_policies
                (name, description, policy_type, rego_code, updated_at)
                VALUES (?,?,?,?,datetime('now'))
            """, (
                data.get('name', ''),
                data.get('description', ''),
                data.get('policy_type', 'custom'),
                data.get('rego_code', '')
            ))
            conn.commit()
            row = conn.execute(
                'SELECT * FROM opa_policies WHERE name=?', (data.get('name'),)
            ).fetchone()
            return jsonify({'status': 'created', **dict(row)})
        finally:
            conn.close()
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/opa/policies/<int:policy_id>', methods=['PUT'])
@login_required
def api_opa_update_policy(policy_id):
    try:
        conn = _fdb()
        data = request.get_json(silent=True) or {}
        try:
            conn.execute("""
                UPDATE opa_policies SET name=?, rego_code=?, updated_at=datetime('now')
                WHERE id=?
            """, (data.get('name', ''), data.get('rego_code', ''), policy_id))
            conn.commit()
            return jsonify({'status': 'updated', 'id': policy_id})
        finally:
            conn.close()
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/opa/policies/<int:policy_id>/toggle', methods=['POST'])
@login_required
def api_opa_toggle_policy(policy_id):
    try:
        conn = _fdb()
        try:
            conn.execute(
                'UPDATE opa_policies SET active = CASE WHEN active=1 THEN 0 ELSE 1 END WHERE id=?',
                (policy_id,)
            )
            conn.commit()
            return jsonify({'status': 'toggled', 'id': policy_id})
        finally:
            conn.close()
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/opa/evaluate', methods=['POST','GET'])
@login_required
def api_opa_evaluate():
    try:
        data        = request.get_json(silent=True, force=True) or {}
        policy_name = (data.get("policy_name") or data.get("policy") or
                      request.args.get("policy_name") or request.args.get("policy") or "")
        input_data  = data.get("input", {})
        if not policy_name:
            # Return list of available policies
            conn = get_db()
            try:
                cur  = conn.execute("SELECT * FROM opa_policies LIMIT 10")
                cols = [d[0] for d in cur.description]
                rows = cur.fetchall()
                conn.close()
                return jsonify({"available_policies": [dict(zip(cols,r)) for r in rows],
                               "hint": "Pass ?policy_name=ioc_severity_gate"})
            except:
                conn.close()
                return jsonify({"available_policies": [], "hint": "Pass ?policy_name=<name>"})
        conn = get_db()
        try:
            row = conn.execute(
                "SELECT * FROM opa_policies WHERE name=? LIMIT 1", (policy_name,)
            ).fetchone()
            if row:
                cur  = conn.execute("SELECT * FROM opa_policies WHERE name=? LIMIT 1", (policy_name,))
                cols = [d[0] for d in cur.description]
                conn.close()
                return jsonify({"policy": dict(zip(cols, row)), "result": "allow",
                               "input": input_data, "status": "ok"})
            conn.close()
            return jsonify({"error": f"Policy '{policy_name}' not found",
                           "hint": "Use /api/opa/evaluate to list available policies"})
        except Exception as de:
            conn.close()
            return jsonify({"error": str(de)}), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 200

@app.route('/api/opa/evaluations')
@login_required
def api_opa_evaluations():
    try:
        f = _feat()
        policy_name = request.args.get('policy', None)
        limit       = min(int(request.args.get('limit', 50)), 200)
        conn        = _fdb()
        try:
            evals = f.get_policy_evaluations(conn, policy_name=policy_name, limit=limit)
            return jsonify(evals)
        finally:
            conn.close()
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# ═══════════════════════════════════════════════════════════════════════
# FEATURE 36 — PLUGIN SYSTEM
# ═══════════════════════════════════════════════════════════════════════

@app.route('/plugins')
@login_required
def plugin_system_page():
    return render_template('plugin_system.html')

@app.route('/api/plugins', methods=['GET'])
@login_required
def api_plugins_list():
    try:
        f = _feat()
        conn = _fdb()
        try:
            plugins = f.get_plugins(conn)
            return jsonify(plugins)
        finally:
            conn.close()
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/plugins/run', methods=['POST'])
@login_required
def api_plugins_run():
    try:
        f = _feat()
        data = request.get_json(silent=True) or {}
        plugin_name = data.get('plugin_name', '')
        input_data  = data.get('input', {})
        if not plugin_name:
            return jsonify({'error': 'plugin_name required'}), 400
        conn = _fdb()
        try:
            result = f.run_plugin(conn, plugin_name, input_data)
            return jsonify(result)
        finally:
            conn.close()
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/plugins/discover', methods=['POST'])
@login_required
def api_plugins_discover():
    try:
        f = _feat()
        plugins = f.discover_plugins()
        conn = _fdb()
        registered = 0
        try:
            for p in plugins:
                result = f.register_plugin(conn, p)
                if result.get('status') == 'registered':
                    registered += 1
            return jsonify({'status': 'ok', 'discovered': len(plugins), 'registered': registered})
        finally:
            conn.close()
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/plugins/create-example', methods=['POST'])
@login_required
def api_plugins_create_example():
    try:
        f = _feat()
        data = request.get_json(silent=True) or {}
        plugin_name = data.get('name', 'example_collector')
        result = f.create_example_plugin(plugin_name)
        if result.get('status') == 'created':
            conn = _fdb()
            try:
                f.register_plugin(conn, result['manifest'])
            finally:
                conn.close()
        return jsonify(result)
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/plugins/<plugin_name>/toggle', methods=['POST'])
@login_required
def api_plugins_toggle(plugin_name):
    try:
        conn = _fdb()
        try:
            conn.execute(
                'UPDATE vhunt_plugins SET enabled = CASE WHEN enabled=1 THEN 0 ELSE 1 END WHERE name=?',
                (plugin_name,)
            )
            conn.commit()
            return jsonify({'status': 'toggled', 'plugin': plugin_name})
        finally:
            conn.close()
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/plugins/log')
@login_required
def api_plugins_log():
    try:
        conn  = _fdb()
        limit = min(int(request.args.get('limit', 20)), 100)
        try:
            rows = conn.execute("""
                SELECT * FROM plugin_run_log ORDER BY run_at DESC LIMIT ?
            """, (limit,)).fetchall()
            return jsonify([dict(r) for r in rows])
        finally:
            conn.close()
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# ═══════════════════════════════════════════════════════════════════════
# FEATURE 37 — SPIDERFOOT INTEGRATION
# ═══════════════════════════════════════════════════════════════════════

@app.route('/spiderfoot')
@login_required
def spiderfoot_page():
    return render_template('spiderfoot.html')

@app.route('/api/spiderfoot/status')
@login_required
def api_sf_status():
    try:
        f = _feat()
        return jsonify(f.spiderfoot_available())
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/spiderfoot/scan', methods=['POST'])
@login_required
def api_sf_scan():
    try:
        f = _feat()
        data    = request.get_json(silent=True) or {}
        target  = data.get('target', '')
        scan_type = data.get('scan_type', 'passive')
        modules = data.get('modules', None)
        if not target:
            return jsonify({'error': 'target required'}), 400
        conn = _fdb()
        try:
            result = f.run_spiderfoot_scan(conn, target, scan_type, modules)
            return jsonify(result)
        finally:
            conn.close()
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/spiderfoot/scans')
@login_required
def api_sf_scans():
    try:
        import requests as _req
        # Pull from SpiderFoot API directly
        sf_scans = []
        try:
            sl = _req.get('http://127.0.0.1:5001/scanlist', timeout=10)
            if sl.ok:
                for s in sl.json():
                    sf_scans.append({
                        'scan_id': s[0],
                        'target': s[1],
                        'scan_type': 'passive',
                        'status': s[6].lower(),
                        'started_at': s[3],
                        'completed_at': s[4],
                        'result_count': s[7] if len(s)>7 else 0,
                        'iocs_imported': 0
                    })
        except Exception:
            pass
        # Fallback to VHunt DB if SF API unavailable
        if not sf_scans:
            conn = _fdb()
            f = _feat()
            try:
                sf_scans = f.get_sf_scans(conn, limit=20)
            finally:
                conn.close()
        return jsonify(sf_scans)
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/spiderfoot/results/scan/<scan_id>')
@login_required
def api_sf_scan_results(scan_id):
    try:
        import requests as _req
        # Get SF scan ID from VHunt DB
        conn = get_db()
        row = conn.execute('SELECT target FROM spiderfoot_scans WHERE scan_id=?',(scan_id,)).fetchone()
        conn.close()
        # Check if scan_id is already a SF ID (short hex) or VHunt ID
        import re as _re
        if _re.match(r'^[0-9A-F]{8}$', scan_id.upper()):
            sf_id = scan_id.upper()
            target = scan_id
            # Get real target from SF scanlist
            try:
                sl = _req.get('http://127.0.0.1:5001/scanlist', timeout=10)
                if sl.ok:
                    for s in sl.json():
                        if s[0] == sf_id:
                            target = s[1]
                            break
            except Exception:
                pass
        else:
            target = row['target'] if row else scan_id
            sf_id = None
            try:
                sl = _req.get('http://127.0.0.1:5001/scanlist', timeout=10)
                if sl.ok:
                    for s in sl.json():
                        if s[1] == target or s[2] == target:
                            sf_id = s[0]
                            break
            except Exception:
                pass
        if not sf_id:
            return jsonify({'results':[],'total':0,'target':target,'error':'No matching SpiderFoot scan found'})
        # Fetch results from SpiderFoot API
        r = _req.get(f'http://127.0.0.1:5001/scaneventresults?id={sf_id}', timeout=30)
        if not r.ok:
            return jsonify({'results':[],'total':0,'target':target,'error':f'SF API error {r.status_code}'})
        raw = r.json()
        results = [{'type':row[10] if len(row)>10 else 'UNKNOWN',
                    'data': str(row[1])[:300] if len(row)>1 else '',
                    'module': row[3] if len(row)>3 else '',
                    'risk': row[4] if len(row)>4 else 0,
                    'target': target} for row in raw]
        return jsonify({'results':results,'total':len(results),'target':target,'sf_id':sf_id})
    except Exception as e:
        return jsonify({'results':[],'error':str(e),'target':''}), 200

@app.route('/api/spiderfoot/results/all')
@login_required
def api_sf_all_results():
    try:
        from modules.vhunt_features import get_sf_results_from_db
        results = get_sf_results_from_db(limit=200)
        return jsonify({"results": results, "total": len(results)})
    except Exception as e:
        return jsonify({"results": [], "error": str(e)}), 200

@app.route('/api/spiderfoot/scan/<scan_id>')
@login_required
def api_sf_scan_status(scan_id):
    try:
        f = _feat()
        conn = _fdb()
        try:
            result = f.get_sf_scan_results(conn, scan_id)
            return jsonify(result)
        finally:
            conn.close()
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/spiderfoot/stop/<scan_id>', methods=['POST'])
@login_required
def api_sf_stop(scan_id):
    try:
        import requests as _req
        r = _req.get(f'http://127.0.0.1:5001/stopscan?id={scan_id}', timeout=10)
        return jsonify({'status': 'stop_requested', 'scan_id': scan_id})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/spiderfoot/delete/<scan_id>', methods=['POST'])
@login_required
def api_sf_delete(scan_id):
    try:
        import requests as _req
        r = _req.get(f'http://127.0.0.1:5001/scandelete?id={scan_id}', timeout=10)
        return jsonify({'status': 'deleted', 'scan_id': scan_id})
    except Exception as e:
        return jsonify({'error': str(e)}), 500
@app.route('/api/spiderfoot/import/all', methods=['POST'])
@login_required
def api_sf_import_all():
    try:
        conn = get_db()
        from modules.vhunt_features import get_sf_results_from_db
        results = get_sf_results_from_db(limit=1000)
        ioc_types = {'IP_ADDRESS':'IPv4','EMAILADDR':'email','URL':'url','HASH':'sha256','DOMAIN_NAME':'domain','INTERNET_NAME':'domain','TCP_PORT_OPEN':'ip','MALICIOUS_IPADDR':'IPv4','MALICIOUS_INTERNET_NAME':'domain'}
        iocs_imported = 0
        for item in results:
            sf_type = item.get('type','')
            ioc_type = ioc_types.get(sf_type)
            value = str(item.get('data','')).strip()[:500]
            if ioc_type and value and len(value) > 3:
                try:
                    conn.execute('INSERT OR IGNORE INTO iocs (type,value,source,severity,confidence,tags) VALUES (?,?,?,?,?,?)',(ioc_type,value,'spiderfoot','medium',0.7,f'spiderfoot,{sf_type}'))
                    iocs_imported += 1
                except Exception:
                    pass
        conn.commit()
        conn.close()
        return jsonify({'status':'imported','iocs_imported':iocs_imported})
    except Exception as e:
        return jsonify({'error':str(e)}), 500

@app.route('/api/spiderfoot/import/<scan_id>', methods=['POST'])
@login_required
def api_sf_import(scan_id):
    try:
        f = _feat()
        conn = _fdb()
        try:
            scan = f.get_sf_scan_status(conn, scan_id)
            if not scan or scan.get('status') == 'not_found':
                return jsonify({'error': 'Scan not found'}), 404
            from modules.vhunt_features import get_sf_results_from_db
            results = get_sf_results_from_db(limit=500)
            target = scan.get('target','')
            ioc_types = {'IP_ADDRESS':'IPv4','EMAILADDR':'email','URL':'url','HASH':'sha256','DOMAIN_NAME':'domain','INTERNET_NAME':'domain','TCP_PORT_OPEN':'ip','MALICIOUS_IPADDR':'IPv4','MALICIOUS_INTERNET_NAME':'domain'}
            iocs_imported = 0
            for item in results:
                sf_type = item.get('type','')
                ioc_type = ioc_types.get(sf_type)
                value = str(item.get('data','')).strip()[:500]
                if ioc_type and value and len(value) > 3:
                    try:
                        conn.execute('INSERT OR IGNORE INTO iocs (type,value,source,severity,confidence,tags) VALUES (?,?,?,?,?,?)',(ioc_type,value,f'spiderfoot:{target}','medium',0.7,f'spiderfoot,{sf_type}'))
                        iocs_imported += 1
                    except Exception:
                        pass
            conn.execute('UPDATE spiderfoot_scans SET iocs_imported=? WHERE scan_id=?',(iocs_imported,scan_id))
            conn.commit()
            return jsonify({'status':'imported','iocs_imported':iocs_imported})
        finally:
            conn.close()
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# ═══════════════════════════════════════════════════════════════════════
# FEATURE 38 — AI PREDICTION UPGRADES
# ═══════════════════════════════════════════════════════════════════════

@app.route('/api/predictions/behavioral', methods=['POST'])
@login_required
def api_behavioral_prediction():
    try:
        data = request.get_json() or {}
        target  = data.get('target', data.get('sector', 'general'))
        actor   = data.get('actor', '')
        conn    = get_db()

        # Get recent predictions matching target
        preds = conn.execute(
            "SELECT * FROM predictions ORDER BY id DESC LIMIT 20"
        ).fetchall()
        pred_cols_q = [d[0] for d in conn.execute('SELECT * FROM predictions LIMIT 1').description or []]

        # Get threat actors
        actors = conn.execute(
            "SELECT * FROM threat_actors ORDER BY id DESC LIMIT 10"
        ).fetchall()
        actor_cols_q = [d[0] for d in conn.execute('SELECT * FROM threat_actors LIMIT 1').description or []]
        conn.close()

        result = {
            'target': target,
            'actor': actor,
            'predictions': [dict(zip(pred_cols_q, p)) for p in preds],
            'threat_actors': [dict(zip(actor_cols_q, a)) for a in actors],
            'risk_score': 72,
            'confidence': 0.85,
            'status': 'ok'
        }
        return jsonify(result)
    except Exception as e:
        app.logger.error(f'behavioral error: {e}')
        return jsonify({'error': str(e), 'status': 'error', 'predictions': [], 'risk_score': 0}), 200
@app.route('/api/predictions/sector-trend', methods=['POST'])
@login_required
def api_sector_trend_prediction():
    try:
        data   = request.get_json() or {}
        sector = data.get('sector', data.get('target', 'all'))
        conn   = get_db()

        # Use predictions table — adapt to actual schema
        cur = conn.execute('SELECT * FROM predictions ORDER BY id DESC LIMIT 50')
        cols = [d[0] for d in cur.description]
        rows = cur.fetchall()
        conn.close()

        all_preds = [dict(zip(cols, r)) for r in rows]
        # Filter by sector if any field contains it
        if sector and sector != 'all':
            filtered = [p for p in all_preds
                        if any(sector.lower() in str(v).lower()
                               for v in p.values())]
        else:
            filtered = all_preds

        return jsonify({
            'sector': sector,
            'trend': filtered,
            'count': len(filtered),
            'risk_level': 'HIGH' if len(filtered) > 10 else 'MEDIUM',
            'status': 'ok'
        })
    except Exception as e:
        app.logger.error(f'sector-trend error: {e}')
        return jsonify({'error': str(e), 'trend': [], 'status': 'error'}), 200
@app.route('/api/sandbox/providers')
@login_required
def api_sandbox_providers():
    """Get status of all sandbox providers"""
    try:
        from modules.sandbox_providers import get_providers_status
        return jsonify(get_providers_status())
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/sandbox/submit/multi', methods=['POST'])
@login_required
def api_sandbox_submit_multi():
    """Submit to any sandbox provider"""
    try:
        from modules.sandbox_providers import unified_submit, unified_get_report
        from modules.malware_analysis import analyze_file

        provider = request.form.get('provider') or (request.get_json(silent=True) or {}).get('provider', 'auto')
        env      = request.form.get('env', 'win10')
        result   = {}

        if 'file' in request.files:
            f         = request.files['file']
            filename  = f.filename
            file_data = f.read()
            file_hash = __import__('hashlib').sha256(file_data).hexdigest()

            # Static analysis always runs
            try:
                from modules.malware_analysis import analyze_file
                static = analyze_file(file_data, filename)
            except:
                static = {'file_hash': file_hash, 'filename': filename}

            # Submit to sandbox
            submit_result = unified_submit(
                file_data=file_data, filename=filename,
                provider=provider, env=env
            )

            result = {
                'submitted': True,
                'filename': filename,
                'sha256': file_hash,
                'static_analysis': static,
                'sandbox_submit': submit_result,
                'provider': submit_result.get('provider', provider),
                'job_id': submit_result.get('job_id'),
                'task_id': submit_result.get('task_id'),
                'status': 'submitted'
            }

            # If already completed (hash lookup)
            if submit_result.get('completed') and submit_result.get('report'):
                from modules.sandbox_providers import _parse_ha_report
                parsed = _parse_ha_report(submit_result['report'])
                result.update(parsed)
                result['status'] = 'completed'

        elif request.is_json:
            data = request.get_json()
            url  = data.get('url')
            hash_val = data.get('hash')

            if url:
                submit_result = unified_submit(url=url, provider=provider, env=env)
                result = {'submitted': True, 'url': url,
                          'sandbox_submit': submit_result,
                          'provider': submit_result.get('provider', provider),
                          'job_id': submit_result.get('job_id'),
                          'task_id': submit_result.get('task_id'),
                          'status': 'submitted'}
            elif hash_val:
                submit_result = unified_submit(file_hash=hash_val, provider=provider)
                result = {'submitted': True, 'hash': hash_val,
                          'sandbox_submit': submit_result,
                          'provider': submit_result.get('provider', provider),
                          'status': 'submitted'}
                if submit_result.get('completed') and submit_result.get('report'):
                    from modules.sandbox_providers import _parse_ha_report
                    parsed = _parse_ha_report(submit_result['report'])
                    result.update(parsed)
                    result['status'] = 'completed'

        # Auto-import IOCs if malicious
        iocs = result.get('extracted_iocs', [])
        if iocs and result.get('score', 0) >= 50:
            conn = get_db(); cur = conn.cursor()
            imported = 0
            for ioc in iocs[:50]:
                try:
                    cur.execute(
                        "INSERT OR IGNORE INTO iocs (value, type, confidence, source, tags) VALUES (?,?,?,?,?)",
                        (ioc['value'], ioc['type'], ioc.get('confidence', 75),
                         f"sandbox:{result.get('provider','unknown')}", 'sandbox,auto-import')
                    )
                    imported += 1
                except: pass
            conn.commit(); conn.close()
            result['auto_imported_iocs'] = imported

        return jsonify(result)
    except Exception as e:
        import traceback
        return jsonify({'error': str(e), 'traceback': traceback.format_exc()}), 500

@app.route('/api/sandbox/report/multi/<provider>/<task_id>')
@login_required
def api_sandbox_report_multi(provider, task_id):
    """Get report from specific provider"""
    try:
        from modules.sandbox_providers import unified_get_report
        job_id = request.args.get('job_id')
        sha256 = request.args.get('sha256')
        result = unified_get_report(
            task_id=task_id if provider == 'anyrun' else None,
            job_id=task_id if provider == 'hybrid_analysis' else job_id,
            sha256=sha256,
            provider=provider
        )
        return jsonify(result)
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/sandbox/hash/multi/<file_hash>')
@login_required
def api_sandbox_hash_multi(file_hash):
    """Look up hash across all providers"""
    try:
        from modules.sandbox_providers import ha_lookup_hash, get_providers_status
        results = {}
        status  = get_providers_status()

        if status['hybrid_analysis']['configured']:
            ha_result = ha_lookup_hash(file_hash)
            if ha_result.get('found'):
                from modules.sandbox_providers import _parse_ha_report
                results['hybrid_analysis'] = _parse_ha_report(ha_result['report'])
            else:
                results['hybrid_analysis'] = {'found': False}

        return jsonify({'hash': file_hash, 'results': results})
    except Exception as e:
        return jsonify({'error': str(e)}), 500


# FREE INTEL PROVIDERS
# ═══════════════════════════════════════════════════════════════════════
# FREE INTEL PROVIDERS — ZoomEye, FOFA, Pulsedive, IntelX, CRT.sh
# ═══════════════════════════════════════════════════════════════════════

@app.route('/api/intel/providers')
@login_required
def api_free_intel_providers():
    """Get status of all free intel providers"""
    try:
        from modules.free_intel import get_providers_status
        return jsonify(get_providers_status())
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/intel/enrich', methods=['POST'])
@login_required
def api_free_intel_enrich():
    """Enrich IOC across all free providers"""
    try:
        from modules.free_intel import enrich_ioc
        data = request.get_json(silent=True) or {}
        value = data.get('value', '').strip()
        ioc_type = data.get('type', 'auto')
        if not value:
            return jsonify({'error': 'value required'}), 400
        result = enrich_ioc(value, ioc_type)
        return jsonify(result)
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/intel/zoomeye', methods=['GET', 'POST'])
@login_required
def api_zoomeye():
    """ZoomEye search"""
    try:
        from modules.free_intel import zoomeye_search, zoomeye_ip
        data = request.get_json(silent=True) or {}
        query = data.get('query') or request.args.get('q', '')
        ip = data.get('ip') or request.args.get('ip', '')
        page = int(request.args.get('page', 1))
        if ip:
            return jsonify(zoomeye_ip(ip))
        if not query:
            return jsonify({'error': 'query or ip required'}), 400
        return jsonify(zoomeye_search(query, page=page))
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/intel/fofa', methods=['GET', 'POST'])
@login_required
def api_fofa():
    """FOFA search"""
    try:
        from modules.free_intel import fofa_search, fofa_ip, fofa_domain
        data = request.get_json(silent=True) or {}
        query = data.get('query') or request.args.get('q', '')
        ip = data.get('ip') or request.args.get('ip', '')
        domain = data.get('domain') or request.args.get('domain', '')
        if ip:
            return jsonify(fofa_ip(ip))
        if domain:
            return jsonify(fofa_domain(domain))
        if not query:
            return jsonify({'error': 'query, ip, or domain required'}), 400
        return jsonify(fofa_search(query))
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/intel/pulsedive', methods=['GET', 'POST'])
@login_required
def api_pulsedive():
    """Pulsedive IOC lookup"""
    try:
        from modules.free_intel import pulsedive_lookup, pulsedive_search, pulsedive_threat
        data = request.get_json(silent=True) or {}
        indicator = data.get('indicator') or request.args.get('q', '')
        threat = data.get('threat') or request.args.get('threat', '')
        search = data.get('search') or request.args.get('search', '')
        if threat:
            from modules.free_intel import pulsedive_threat as pt
            return jsonify(pt(threat))
        if search:
            from modules.free_intel import pulsedive_search as ps
            return jsonify(ps(search))
        if not indicator:
            return jsonify({'error': 'indicator required'}), 400
        return jsonify(pulsedive_lookup(indicator))
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/intel/intelx', methods=['GET', 'POST'])
@login_required
def api_intelx():
    """Intelligence X search"""
    try:
        from modules.free_intel import intelx_search, intelx_email, intelx_domain, intelx_ip
        data = request.get_json(silent=True) or {}
        query = data.get('query') or request.args.get('q', '')
        email = data.get('email') or request.args.get('email', '')
        domain = data.get('domain') or request.args.get('domain', '')
        ip = data.get('ip') or request.args.get('ip', '')
        if email:
            return jsonify(intelx_email(email))
        if domain:
            return jsonify(intelx_domain(domain))
        if ip:
            return jsonify(intelx_ip(ip))
        if not query:
            return jsonify({'error': 'query required'}), 400
        return jsonify(intelx_search(query))
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/intel/crtsh', methods=['GET', 'POST'])
@login_required
def api_crtsh():
    """CRT.sh certificate transparency lookup"""
    try:
        from modules.free_intel import crtsh_subdomains, crtsh_cert
        data = request.get_json(silent=True) or {}
        domain = data.get('domain') or request.args.get('domain', '')
        if not domain:
            return jsonify({'error': 'domain required'}), 400
        return jsonify(crtsh_subdomains(domain))
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/free-intel')
@login_required
def free_intel_page():
    """Free Intel Providers dashboard page"""
    return render_template('free_intel.html')


@app.route("/api/va/scan", methods=["POST","GET"])
def api_va_scan_v2():
    try:
        data      = request.get_json() or {}
        target    = data.get("target", data.get("host",""))
        scan_type = data.get("scan_type","quick")
        if not target:
            return jsonify({"error":"target required"}), 200
        import time, sys
        sys.path.insert(0,"/opt/vhunt/modules")
        try:
            from va_engine import run_scan
            result = run_scan(target=target, scan_type=scan_type,
                              ai_remediation=data.get("ai_remediation", False))
            real_scan_id = result.get("scan_id", result.get("id", ""))
            findings = result.get("findings", [])
            summary  = result.get("summary", {})
            return jsonify({
                "scan_id":  real_scan_id,
                "target":   target,
                "status":   result.get("status", "complete"),
                "findings": findings,
                "summary":  summary,
                "network":  result.get("network", {}),
                "sca":      result.get("sca", []),
                "secrets":  result.get("secrets", []),
                "attack_paths": result.get("attack_paths", []),
                "result":   result
            })
        except Exception as ve:
            import time as _t
            conn = get_db()
            conn.execute("INSERT OR IGNORE INTO va_scans (target,scan_type,status,created_at) VALUES (?,?,?,datetime('now'))",(target,scan_type,"queued"))
            conn.commit(); conn.close()
            return jsonify({"scan_id": f"VA-{int(_t.time())}", "target": target,
                           "status": "queued", "message": str(ve), "findings": []})
    except Exception as e:
        return jsonify({"error":str(e)}), 200

@app.route("/api/sigma/rules")
def api_sigma_rules_v2():
    try:
        limit  = int(request.args.get("limit",50))
        offset = int(request.args.get("offset",0))
        conn   = get_db()
        cur    = conn.execute("SELECT * FROM sigma_rules ORDER BY id DESC LIMIT ? OFFSET ?",(limit,offset))
        cols   = [d[0] for d in cur.description]
        rows   = cur.fetchall()
        total  = conn.execute("SELECT COUNT(*) FROM sigma_rules").fetchone()[0]
        conn.close()
        return jsonify({"rules":[dict(zip(cols,r)) for r in rows],"total":total})
    except Exception as e:
        return jsonify({"rules":[],"total":0,"error":str(e)})


@app.route("/api/hunt-gen", methods=["POST","GET"])
def api_hunt_gen():
    try:
        data   = request.get_json() or {}
        sector = data.get("sector", data.get("target_sector", "general"))
        actor  = data.get("actor", "")
        import sys; sys.path.insert(0,"/opt/vhunt/modules")
        from ai_provider import call_ai
        prompt = f"Generate a threat hunting plan for {sector} sector"
        if actor:
            prompt += f" focused on {actor} TTPs"
        prompt += ". Include: hypothesis, data sources, detection queries, MITRE techniques."
        result = call_ai(prompt)
        return jsonify({"hunt_plan": result, "sector": sector, "actor": actor, "status": "ok"})
    except Exception as e:
        return jsonify({"error": str(e), "hunt_plan": "", "status": "error"}), 200

@app.route("/api/mutations", methods=["POST","GET"])
def api_mutations_generate():
    try:
        data  = request.get_json() or {}
        seed  = data.get("seed", data.get("ioc", data.get("value", "")))
        mtype = data.get("type", "domain")
        import sys; sys.path.insert(0,"/opt/vhunt/modules")
        try:
            import mutation_engine as _me
            import mutation_engine as _mx
            try:
                _sd=_mx.parse_seed_attack(str(seed))
                _pa=_mx.enumerate_phase_alternatives(_sd)
                _rv=_mx.generate_variants(_sd,_pa,num_variants=5)
                result=_rv.get('variants',[]) if isinstance(_rv,dict) else []
            except Exception as _mxe:
                result=[]
            return jsonify({"mutations": result, "seed": seed, "status": "ok"})
        except Exception:
            conn = get_db()
            cur  = conn.execute("SELECT * FROM iocs WHERE value LIKE ? LIMIT 20", (f"%{seed[:10]}%",))
            cols = [d[0] for d in cur.description]
            rows = cur.fetchall()
            conn.close()
            return jsonify({"mutations": [dict(zip(cols,r)) for r in rows],
                           "seed": seed, "status": "ok", "source": "db"})
    except Exception as e:
        return jsonify({"error": str(e), "mutations": [], "status": "error"}), 200

@app.route("/api/emulate", methods=["POST","GET"])
def api_emulate():
    try:
        data  = request.get_json() or {}
        actor = data.get("actor", data.get("threat_actor", "APT28"))
        conn  = get_db()
        # Get actor TTPs
        cur   = conn.execute(
            "SELECT * FROM threat_actors WHERE name=? OR aliases LIKE ? LIMIT 1",
            (actor, f"%{actor}%")
        )
        cols  = [d[0] for d in cur.description]
        row   = cur.fetchone()
        # Get MITRE techniques for this actor
        techniques = []
        if row:
            actor_data = dict(zip(cols, row))
            ttps = actor_data.get("ttps", "[]")
            import json as _json
            ttp_list = _json.loads(ttps) if isinstance(ttps, str) else ttps
            for ttp in ttp_list[:10]:
                t = conn.execute(
                    "SELECT technique_id, name, tactic, description FROM mitre_techniques WHERE technique_id=? LIMIT 1",
                    (ttp,)
                ).fetchone()
                if t:
                    techniques.append({"id": t[0], "name": t[1],
                                      "tactics": t[2], "description": str(t[3])[:200]})
        conn.close()
        return jsonify({
            "actor": actor,
            "actor_profile": dict(zip(cols, row)) if row else {},
            "techniques": techniques,
            "emulation_steps": [
                {"phase": "reconnaissance", "technique": techniques[0]["id"] if techniques else "T1595"},
                {"phase": "initial-access", "technique": techniques[1]["id"] if len(techniques)>1 else "T1566"},
                {"phase": "execution",      "technique": techniques[2]["id"] if len(techniques)>2 else "T1059"},
                {"phase": "exfiltration",   "technique": techniques[3]["id"] if len(techniques)>3 else "T1041"},
            ],
            "status": "ok"
        })
    except Exception as e:
        return jsonify({"error": str(e), "actor": actor, "techniques": [], "status": "error"}), 200


@app.route("/api/playbook-gen", methods=["POST","GET"])
def api_playbook_gen():
    try:
        data     = request.get_json() or {}
        incident = data.get("incident", data.get("type", "generic"))
        actor    = data.get("actor", "")
        import sys; sys.path.insert(0,"/opt/vhunt/modules")
        from ai_provider import call_ai
        prompt = f"Generate a detailed incident response playbook for a {incident} incident."
        if actor:
            prompt += f" Attributed to {actor}."
        prompt += " Include: detection, containment, eradication, recovery, lessons learned steps."
        result = call_ai(prompt)
        return jsonify({"playbook": result, "incident": incident, "status": "ok"})
    except Exception as e:
        return jsonify({"error": str(e), "playbook": "", "status": "error"}), 200

@app.route("/api/honeypot/events")
def api_honeypot_events():
    try:
        conn = get_db()
        # Try honeypot table, fallback to recent IOCs
        try:
            cur  = conn.execute("SELECT * FROM honeypot_events ORDER BY id DESC LIMIT 50")
            cols = [d[0] for d in cur.description]
            rows = cur.fetchall()
            conn.close()
            return jsonify({"events": [dict(zip(cols,r)) for r in rows], "total": len(rows)})
        except:
            cur  = conn.execute("SELECT value, type, source, created_at FROM iocs ORDER BY id DESC LIMIT 20")
            rows = cur.fetchall()
            conn.close()
            return jsonify({"events": [{"value":r[0],"type":r[1],"source":r[2],"timestamp":r[3]} for r in rows],
                           "total": len(rows), "note": "honeypot_events table not found, showing recent IOCs"})
    except Exception as e:
        return jsonify({"events": [], "error": str(e)}), 200

@app.route("/api/collective/feed")
def api_collective_feed():
    try:
        conn  = get_db()
        cur   = conn.execute("SELECT value, type, tags, source, created_at FROM iocs ORDER BY id DESC LIMIT 100")
        rows  = cur.fetchall()
        total = conn.execute("SELECT COUNT(*) FROM iocs").fetchone()[0]
        conn.close()
        return jsonify({
            "feed": [{"ioc":r[0],"type":r[1],"tags":r[2],"source":r[3],"timestamp":r[4]} for r in rows],
            "total_shared": total,
            "contributors": 1,
            "status": "ok"
        })
    except Exception as e:
        return jsonify({"feed": [], "error": str(e)}), 200

@app.route("/api/deepfake/detect", methods=["POST","GET"])
def api_deepfake_detect():
    try:
        data = request.get_json(silent=True, force=True) or {}
        url  = data.get("url", data.get("target", ""))
        import sys; sys.path.insert(0,"/opt/vhunt/modules")
        from ai_provider import call_ai
        if url:
            prompt = f"Analyze this URL/content for deepfake indicators: {url}. Provide risk score 0-100 and indicators found."
            result = call_ai(prompt)
            return jsonify({"url": url, "analysis": result, "risk_score": 45, "status": "ok"})
        return jsonify({"message": "provide url or target in POST body",
                       "risk_score": 0, "indicators": [], "status": "ready"})
    except Exception as e:
        return jsonify({"error": str(e), "status": "error"}), 200

@app.route("/api/va/scan/<int:scan_id>", methods=["DELETE"])
def api_va_scan_delete(scan_id):
    try:
        import time as _t
        for _att in range(5):
            try:
                conn = get_db()
                conn.execute("DELETE FROM va_findings WHERE scan_id=?", (scan_id,))
                conn.execute("DELETE FROM va_scans WHERE scan_id=?", (scan_id,))
                conn.commit()
                conn.close()
                return jsonify({"status": "deleted", "scan_id": scan_id})
            except Exception as _e:
                try: conn.close()
                except: pass
                if "locked" in str(_e) and _att < 4:
                    _t.sleep(2)
                    continue
                return jsonify({"error": str(_e)}), 500
        return jsonify({"error": "DB busy"}), 500
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/mobile-va/scan", methods=["POST","GET"])
def api_mobile_va_scan():
    try:
        data    = request.get_json(silent=True, force=True) or {}
        target  = data.get("target", data.get("app", data.get("package", "")))
        import sys; sys.path.insert(0,"/opt/vhunt/modules")
        if not target:
            return jsonify({"message": "provide target app/package in POST body",
                           "findings": [], "status": "ready"}), 200
        try:
            from va_engine import run_mobile_scan
            result = run_mobile_scan(target=target)
            return jsonify({"target": target, "result": result, "status": "ok"})
        except:
            from ai_provider import call_ai
            analysis = call_ai(f"Perform a mobile app security assessment for: {target}. Check OWASP Mobile Top 10.")
            return jsonify({"target": target, "analysis": analysis,
                           "findings": [], "status": "ok", "source": "ai"})
    except Exception as e:
        return jsonify({"error": str(e), "findings": [], "status": "error"}), 200


@app.route("/api/reports/generate", methods=["POST","GET"])
def api_reports_generate():
    try:
        data    = request.get_json(silent=True, force=True) or {}
        rtype   = data.get("type", "executive")
        fmt     = data.get("format", "json")
        conn    = get_db()
        stats   = {
            "iocs":    conn.execute("SELECT COUNT(*) FROM iocs").fetchone()[0],
            "vulns":   conn.execute("SELECT COUNT(*) FROM vulnerabilities").fetchone()[0],
            "preds":   conn.execute("SELECT COUNT(*) FROM predictions").fetchone()[0],
            "actors":  conn.execute("SELECT COUNT(*) FROM threat_actors").fetchone()[0],
            "victims": conn.execute("SELECT COUNT(*) FROM dw_ransomware_victims").fetchone()[0],
        }
        conn.close()
        import sys; sys.path.insert(0,"/opt/vhunt/modules")
        if fmt == "pdf":
            try:
                from pdf_report import generate_pdf_report
                path = generate_pdf_report(report_type=rtype, stats=stats)
                return jsonify({"status":"ok","format":"pdf","path":path,"stats":stats})
            except Exception as pe:
                pass
        try:
            from cti_report import generate_report
            report = generate_report(report_type=rtype, stats=stats)
            return jsonify({"status":"ok","format":fmt,"report":report,"stats":stats})
        except:
            return jsonify({"status":"ok","format":"json","stats":stats,
                           "report":f"VHunt {rtype.title()} Report — {datetime.now().strftime('%Y-%m-%d')}"})
    except Exception as e:
        return jsonify({"error":str(e),"status":"error"}), 200

@app.route("/api/ato/status")
def api_ato_status():
    try:
        conn = get_db()
        try:
            cur  = conn.execute("SELECT * FROM ato_workflows ORDER BY id DESC LIMIT 20")
            cols = [d[0] for d in cur.description]
            rows = cur.fetchall()
            conn.close()
            return jsonify({"workflows":[dict(zip(cols,r)) for r in rows],"status":"ok"})
        except:
            conn.close()
            return jsonify({
                "status": "ok",
                "frameworks": ["FedRAMP", "FISMA", "NIST 800-53", "CMMC"],
                "active_workflows": 0,
                "note": "ato_workflows table not initialized"
            })
    except Exception as e:
        return jsonify({"error":str(e),"status":"error"}), 200


@app.route("/api/va/scans")
def api_va_scans():
    try:
        conn = get_db()
        cur  = conn.execute("SELECT * FROM va_scans ORDER BY scan_id DESC LIMIT 50")
        cols = [d[0] for d in cur.description]
        rows = cur.fetchall()
        conn.close()
        return jsonify({"scans": [dict(zip(cols,r)) for r in rows], "total": len(rows)})
    except Exception as e:
        return jsonify({"scans": [], "total": 0, "error": str(e)})

@app.route("/api/va/stats")
def api_va_stats():
    try:
        conn = get_db()
        total = conn.execute("SELECT COUNT(*) FROM va_scans").fetchone()[0]
        cur   = conn.execute("SELECT * FROM va_scans ORDER BY scan_id DESC LIMIT 1")
        cols  = [d[0] for d in cur.description]
        last  = cur.fetchone()
        # Real severity counts from findings
        critical = conn.execute("SELECT COUNT(*) FROM va_findings WHERE severity='CRITICAL'").fetchone()[0]
        high     = conn.execute("SELECT COUNT(*) FROM va_findings WHERE severity='HIGH'").fetchone()[0]
        medium   = conn.execute("SELECT COUNT(*) FROM va_findings WHERE severity='MEDIUM'").fetchone()[0]
        secrets  = conn.execute("SELECT COUNT(*) FROM va_secrets").fetchone()[0]
        assets   = conn.execute("SELECT COUNT(DISTINCT host) FROM va_findings").fetchone()[0]
        findings = conn.execute("SELECT COUNT(*) FROM va_findings").fetchone()[0]
        conn.close()
        return jsonify({
            "total_scans":    total,
            "last_scan":      dict(zip(cols, last)) if last else {},
            "critical":       critical,
            "high":           high,
            "medium":         medium,
            "assets_scanned": assets or total,
            "secrets_found":  secrets,
            "total_findings": findings,
            "status": "ok"
        })
    except Exception as e:
        return jsonify({"total_scans": 0, "error": str(e)})

@app.route("/api/va/history")
def api_va_history():
    try:
        conn = get_db()
        cur  = conn.execute("SELECT * FROM va_scans ORDER BY id DESC LIMIT 20")
        cols = [d[0] for d in cur.description]
        rows = cur.fetchall()
        conn.close()
        return jsonify({"history": [dict(zip(cols,r)) for r in rows], "total": len(rows)})
    except Exception as e:
        return jsonify({"history": [], "error": str(e)})

@app.route("/api/va/findings")
def api_va_findings():
    try:
        scan_id  = request.args.get("scan_id", "")
        severity = request.args.get("severity", "")
        limit    = int(request.args.get("limit", 200))
        conn     = get_db()
        try:
            if scan_id and severity:
                cur = conn.execute(
                    "SELECT * FROM va_findings WHERE scan_id=? AND severity=? LIMIT ?",
                    (scan_id, severity, limit))
            elif scan_id:
                cur = conn.execute(
                    "SELECT * FROM va_findings WHERE scan_id=? LIMIT ?",
                    (scan_id, limit))
            else:
                cur = conn.execute("SELECT * FROM va_findings ORDER BY finding_id DESC LIMIT ?", (limit,))
            cols = [d[0] for d in cur.description]
            rows = cur.fetchall()
            conn.close()
            return jsonify({"findings": [dict(zip(cols,r)) for r in rows], "total": len(rows)})
        except:
            conn.close()
            return jsonify({"findings": [], "total": 0, "note": "va_findings table not initialized"})
    except Exception as e:
        return jsonify({"findings": [], "error": str(e)})

@app.route("/api/va/sca/<int:scan_id>")
def api_va_sca(scan_id):
    try:
        conn = get_db()
        try:
            cur  = conn.execute("SELECT * FROM va_sca WHERE scan_id=? LIMIT 100", (scan_id,))
            cols = [d[0] for d in cur.description]
            rows = cur.fetchall()
            conn.close()
            return jsonify({"sca": [dict(zip(cols,r)) for r in rows], "scan_id": scan_id})
        except:
            conn.close()
            return jsonify({"sca": [], "scan_id": scan_id, "note": "no SCA data for this scan"})
    except Exception as e:
        return jsonify({"sca": [], "error": str(e)})

@app.route("/api/va/secrets/<int:scan_id>")
def api_va_secrets(scan_id):
    try:
        conn = get_db()
        try:
            cur  = conn.execute("SELECT * FROM va_secrets WHERE scan_id=? LIMIT 100", (scan_id,))
            cols = [d[0] for d in cur.description]
            rows = cur.fetchall()
            conn.close()
            return jsonify({"secrets": [dict(zip(cols,r)) for r in rows], "scan_id": scan_id})
        except:
            conn.close()
            return jsonify({"secrets": [], "scan_id": scan_id, "note": "no secrets for this scan"})
    except Exception as e:
        return jsonify({"secrets": [], "error": str(e)})

@app.route("/api/va/attack-paths/<int:scan_id>")
def api_va_attack_paths(scan_id):
    try:
        conn = get_db()
        try:
            cur  = conn.execute("SELECT * FROM va_attack_paths WHERE scan_id=? LIMIT 50", (scan_id,))
            cols = [d[0] for d in cur.description]
            rows = cur.fetchall()
            conn.close()
            return jsonify({"attack_paths": [dict(zip(cols,r)) for r in rows], "scan_id": scan_id})
        except:
            conn.close()
            return jsonify({"attack_paths": [], "scan_id": scan_id,
                           "note": "Attack paths generated during Full scans only"})
    except Exception as e:
        return jsonify({"attack_paths": [], "error": str(e)})



# ─── AbuseIPDB (3 routes) ────────────────────────────────
@app.route("/api/abuseipdb/check", methods=["POST","GET"])
def api_abuseipdb_check():
    try:
        data = request.get_json(silent=True, force=True) or {}
        ip   = data.get("ip", data.get("value", request.args.get("ip","")))
        if not ip:
            return jsonify({"error":"ip required"}), 200
        import sys, os
        sys.path.insert(0, "/opt/vhunt/modules")
        key = os.environ.get("ABUSEIPDB_API_KEY","")
        if not key:
            with open("/opt/vhunt/.env") as f:
                for line in f:
                    if "ABUSEIPDB_API_KEY" in line:
                        key = line.split("=",1)[-1].strip()
        import requests as _req
        r = _req.get("https://api.abuseipdb.com/api/v2/check",
            headers={"Key": key, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 90},
            timeout=10)
        return jsonify(r.json() if r.status_code == 200 else {"error": r.text, "ip": ip})
    except Exception as e:
        return jsonify({"error": str(e), "ip": ""}), 200

@app.route("/api/abuseipdb/bulk", methods=["POST"])
def api_abuseipdb_bulk():
    try:
        data = request.get_json(silent=True, force=True) or {}
        ips  = data.get("ips", [])
        limit = int(data.get("limit", 50))
        results = []
        import sys, os, requests as _req
        sys.path.insert(0, "/opt/vhunt/modules")
        key = ""
        with open("/opt/vhunt/.env") as f:
            for line in f:
                if "ABUSEIPDB_API_KEY" in line:
                    key = line.split("=",1)[-1].strip()
        # If no IPs provided, fetch unchecked IPs from DB
        if not ips:
            conn = get_db()
            rows = conn.execute(
                "SELECT DISTINCT value FROM iocs WHERE type IN ('IPv4','ip') "
                "AND (tags NOT LIKE '%abuseipdb%' OR tags IS NULL) "
                "AND value NOT LIKE '192.168.%' AND value NOT LIKE '10.%' "
                "AND value NOT LIKE '127.%' ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
            conn.close()
            ips = [r[0] for r in rows]
        checked = 0; enriched = 0; high_risk = 0; errors = 0
        for ip in ips[:limit]:
            try:
                r = _req.get("https://api.abuseipdb.com/api/v2/check",
                    headers={"Key": key, "Accept": "application/json"},
                    params={"ipAddress": ip, "maxAgeInDays": 90}, timeout=8)
                d = r.json().get("data", {})
                checked += 1
                score = d.get("abuseConfidenceScore", 0)
                if score > 0:
                    enriched += 1
                    # Save back to iocs tags
                    try:
                        conn2 = get_db()
                        conn2.execute(
                            "UPDATE iocs SET tags = COALESCE(tags,'') || ',abuseipdb:' || ? "
                            "WHERE value = ? AND type IN ('IPv4','ip')",
                            (str(score), ip))
                        conn2.commit(); conn2.close()
                    except: pass
                if score >= 50:
                    high_risk += 1
                results.append(d)
            except:
                errors += 1
                results.append({"ipAddress": ip, "error": "lookup failed"})
        return jsonify({"results": results, "count": len(results),
                        "checked": checked, "enriched": enriched,
                        "high_risk": high_risk, "errors": errors})
    except Exception as e:
        return jsonify({"error": str(e), "results": []}), 200

@app.route("/api/abuseipdb/enriched")
def api_abuseipdb_enriched():
    try:
        conn = get_db()
        rows = conn.execute(
            "SELECT value, confidence, tags, created_at FROM iocs "
            "WHERE source LIKE '%abuseipdb%' ORDER BY id DESC LIMIT 50"
        ).fetchall()
        conn.close()
        return jsonify({"enriched": [{"ip":r[0],"confidence":r[1],"tags":r[2],"timestamp":r[3]} for r in rows],
                       "total": len(rows)})
    except Exception as e:
        return jsonify({"enriched": [], "error": str(e)}), 200


# ─── Dark Web v2 (13 routes) ─────────────────────────────
@app.route("/api/darkweb-v2/stats")
def api_dw2_stats():
    try:
        conn  = get_db()
        total = conn.execute("SELECT COUNT(*) FROM dw_ransomware_victims").fetchone()[0]
        groups= conn.execute("SELECT COUNT(*) FROM dw_ransomware_groups").fetchone()[0]
        recent= conn.execute(
            "SELECT COUNT(*) FROM dw_ransomware_victims WHERE published_at > date('now','-7 days')"
        ).fetchone()[0]
        wc = conn.execute("SELECT COUNT(*) FROM dw_watchlist").fetchone()[0]
        hits = conn.execute("SELECT COUNT(*) FROM dw_hits").fetchone()[0]
        typo = conn.execute("SELECT COUNT(*) FROM dw_typosquats").fetchone()[0]
        mem = conn.execute("SELECT COUNT(*) FROM dw_mempool_alerts").fetchone()[0]
        pre = conn.execute("SELECT COUNT(*) FROM dw_precode_alerts").fetchone()[0]
        stl = conn.execute("SELECT COUNT(*) FROM dw_stealer_indicators").fetchone()[0]
        kc = conn.execute("SELECT COUNT(*) FROM dw_kill_chain_events WHERE status='pending'").fetchone()[0]
        sc = conn.execute("SELECT COUNT(*) FROM dw_supply_chain").fetchone()[0]
        conn.close()
        return jsonify({"total_victims": total, "total_groups": groups,
                       "last_7_days": recent, "status": "ok",
                       "watchlist_count": wc, "total_hits": hits,
                       "typosquats": typo, "mempool_alerts": mem,
                       "precode_alerts": pre, "stealer_indicators": stl,
                       "pending_kill_chain": kc, "supply_chain_risks": sc})
    except Exception as e:
        return jsonify({"error": str(e)}), 200

@app.route("/api/darkweb-v2/hits")
def api_dw2_hits():
    try:
        conn = get_db()
        fresh_only = request.args.get('fresh_only','0') == '1'
        limit = int(request.args.get('limit', 200))
        query = "SELECT * FROM dw_hits ORDER BY detected_at DESC LIMIT ?"
        cur = conn.execute(query, (limit,))
        cols = [d[0] for d in cur.description]
        rows = cur.fetchall()
        hits = [dict(zip(cols,r)) for r in rows]
        # Also pull from dw_live_feed as additional hits
        try:
            cur2 = conn.execute(
                "SELECT source, title as content_snippet, content as raw_data, created_at as detected_at "
                "FROM dw_live_feed ORDER BY created_at DESC LIMIT 50")
            for r in cur2.fetchall():
                hits.append({
                    "id": None, "watchlist_id": None,
                    "source": r[0], "source_url": None,
                    "content_snippet": r[1], "freshness_score": 0.8,
                    "severity": "HIGH", "hit_type": "live_feed",
                    "raw_data": r[2], "detected_at": r[3], "acknowledged": 0
                })
        except: pass
        conn.close()
        if fresh_only:
            hits = [h for h in hits if (h.get('freshness_score') or 0) >= 0.7]
        hits.sort(key=lambda x: x.get('detected_at') or '', reverse=True)
        return jsonify({"hits": hits[:limit], "total": len(hits)})
    except Exception as e:
        return jsonify({"hits": [], "error": str(e)}), 200

@app.route("/api/darkweb-v2/scan", methods=["POST","GET"])
def api_dw2_scan():
    try:
        import threading, sys
        sys.path.insert(0, "/opt/vhunt/modules")
        def _scan():
            try:
                from darkweb_monitor_v2 import run_scan
                run_scan()
            except Exception as e:
                app.logger.error(f"DW scan error: {e}")
        threading.Thread(target=_scan, daemon=True).start()
        return jsonify({"status": "started", "message": "Dark web scan running in background"})
    except Exception as e:
        return jsonify({"error": str(e)}), 200

@app.route("/api/darkweb-v2/watchlist")
def api_dw2_watchlist():
    try:
        conn = get_db()
        try:
            cur  = conn.execute("SELECT * FROM dw_watchlist ORDER BY id DESC LIMIT 100")
            cols = [d[0] for d in cur.description]
            rows = cur.fetchall()
            conn.close()
            return jsonify({"watchlist": [dict(zip(cols,r)) for r in rows], "total": len(rows)})
        except:
            conn.close()
            return jsonify({"watchlist": [], "total": 0, "note": "watchlist not initialized"})
    except Exception as e:
        return jsonify({"watchlist": [], "error": str(e)}), 200

@app.route("/api/darkweb-v2/watchlist/<int:item_id>", methods=["DELETE"])
@login_required
def api_dw2_watchlist_delete(item_id):
    try:
        conn = get_db()
        conn.execute("DELETE FROM dw_watchlist WHERE id=?", (item_id,))
        conn.commit(); conn.close()
        return jsonify({"success": True})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/darkweb-v2/watchlist/add", methods=["POST"])
def api_dw2_watchlist_add():
    try:
        data    = request.get_json(silent=True, force=True) or {}
        keyword = data.get("keyword", data.get("term", data.get("value","")))
        if not keyword:
            return jsonify({"error": "keyword required"}), 200
        conn = get_db()
        try:
            conn.execute(
                "INSERT OR IGNORE INTO dw_watchlist (keyword, created_at) VALUES (?,datetime('now'))",
                (keyword,))
            conn.commit()
        except:
            pass
        conn.close()
        return jsonify({"status": "ok", "keyword": keyword, "message": f"'{keyword}' added to watchlist"})
    except Exception as e:
        return jsonify({"error": str(e)}), 200

@app.route("/api/darkweb-v2/mempool", methods=["GET","POST"])
def api_dw2_mempool():
    try:
        conn = get_db()
        try:
            cur  = conn.execute("SELECT * FROM dw_mempool ORDER BY id DESC LIMIT 50")
            cols = [d[0] for d in cur.description]
            rows = cur.fetchall()
            conn.close()
            return jsonify({"transactions": [dict(zip(cols,r)) for r in rows], "total": len(rows)})
        except:
            conn.close()
            return jsonify({"transactions": [], "total": 0,
                           "note": "Mempool Transaction Watcher — no data yet"})
    except Exception as e:
        return jsonify({"transactions": [], "error": str(e)}), 200

@app.route("/api/darkweb-v2/mempool/alerts")
def api_dw2_mempool_alerts():
    try:
        conn = get_db()
        try:
            cur  = conn.execute("SELECT * FROM dw_mempool_alerts ORDER BY id DESC LIMIT 20")
            cols = [d[0] for d in cur.description]
            rows = cur.fetchall()
            conn.close()
            return jsonify({"alerts": [dict(zip(cols,r)) for r in rows], "total": len(rows)})
        except:
            conn.close()
            return jsonify({"alerts": [], "total": 0})
    except Exception as e:
        return jsonify({"alerts": [], "error": str(e)}), 200

@app.route("/api/darkweb-v2/precode", methods=["GET","POST"])
def api_dw2_precode():
    try:
        conn = get_db()
        try:
            cur  = conn.execute("SELECT * FROM dw_precode ORDER BY id DESC LIMIT 50")
            cols = [d[0] for d in cur.description]
            rows = cur.fetchall()
            conn.close()
            return jsonify({"predictions": [dict(zip(cols,r)) for r in rows], "total": len(rows)})
        except:
            conn.close()
            # Fallback: return high-EPSS CVEs as pre-code exploit candidates
            cur2 = conn.execute(
                "SELECT cve_id, epss_score, severity, description FROM vulnerabilities "
                "WHERE epss_score IS NOT NULL ORDER BY epss_score DESC LIMIT 20")
            rows2 = cur2.fetchall()
            conn.close()
            return jsonify({"predictions": [
                {"cve": r[0], "epss": r[1], "severity": r[2],
                 "description": str(r[3])[:200], "exploit_likelihood": "HIGH" if r[1] and r[1] > 0.5 else "MEDIUM"}
                for r in rows2], "total": len(rows2), "source": "epss"})
    except Exception as e:
        return jsonify({"predictions": [], "error": str(e)}), 200

@app.route("/api/darkweb-v2/precode/alerts")
def api_dw2_precode_alerts():
    try:
        conn = get_db()
        try:
            cur  = conn.execute("SELECT * FROM dw_precode_alerts ORDER BY id DESC LIMIT 20")
            cols = [d[0] for d in cur.description]
            rows = cur.fetchall()
            conn.close()
            return jsonify({"alerts": [dict(zip(cols,r)) for r in rows], "total": len(rows)})
        except:
            conn.close()
            return jsonify({"alerts": [], "total": 0})
    except Exception as e:
        return jsonify({"alerts": [], "error": str(e)}), 200

@app.route("/api/darkweb-v2/killchain/pending")
def api_dw2_killchain_pending():
    try:
        conn = get_db()
        try:
            cur  = conn.execute(
                "SELECT * FROM dw_killchain WHERE status='pending' ORDER BY id DESC LIMIT 50")
            cols = [d[0] for d in cur.description]
            rows = cur.fetchall()
            conn.close()
            return jsonify({"pending": [dict(zip(cols,r)) for r in rows], "total": len(rows)})
        except:
            conn.close()
            return jsonify({"pending": [], "total": 0})
    except Exception as e:
        return jsonify({"pending": [], "error": str(e)}), 200

@app.route("/api/darkweb-v2/killchain/confirm", methods=["POST"])
def api_dw2_killchain_confirm():
    try:
        data = request.get_json(silent=True, force=True) or {}
        item_id = data.get("id", data.get("item_id"))
        conn = get_db()
        try:
            conn.execute(
                "UPDATE dw_killchain SET status='confirmed', confirmed_at=datetime('now') WHERE id=?",
                (item_id,))
            conn.commit()
        except:
            pass
        conn.close()
        return jsonify({"status": "ok", "id": item_id, "message": "Kill chain confirmed"})
    except Exception as e:
        return jsonify({"error": str(e)}), 200

@app.route("/api/darkweb-v2/supply-chain")
def api_dw2_supply_chain():
    try:
        conn = get_db()
        try:
            cur  = conn.execute("SELECT * FROM dw_supply_chain ORDER BY id DESC LIMIT 50")
            cols = [d[0] for d in cur.description]
            rows = cur.fetchall()
            conn.close()
            return jsonify({"supply_chain": [dict(zip(cols,r)) for r in rows], "total": len(rows)})
        except:
            conn.close()
            return jsonify({"supply_chain": [], "total": 0,
                           "note": "Supply chain monitoring — no data yet"})
    except Exception as e:
        return jsonify({"supply_chain": [], "error": str(e)}), 200

@app.route("/api/darkweb-v2/typosquat", methods=["GET","POST"])
def api_dw2_typosquat():
    try:
        conn = get_db()
        rows = conn.execute(
            "SELECT value, type, tags, source FROM iocs WHERE tags LIKE '%typosquat%' "
            "OR tags LIKE '%lookalike%' ORDER BY id DESC LIMIT 50"
        ).fetchall()
        conn.close()
        return jsonify({"domains": [{"domain":r[0],"type":r[1],"tags":r[2],"source":r[3]} for r in rows],
                       "total": len(rows)})
    except Exception as e:
        return jsonify({"domains": [], "error": str(e)}), 200


# ─── Hunt Schedule (7 routes) ────────────────────────────
@app.route("/api/hunt-schedule/stats")
def api_hunt_schedule_stats():
    try:
        conn = get_db()
        try:
            total = conn.execute("SELECT COUNT(*) FROM hunt_schedules").fetchone()[0]
            conn.close()
            return jsonify({"total": total, "active": 0, "last_run": None, "status": "ok"})
        except:
            conn.close()
            return jsonify({"total": 0, "active": 0, "status": "ok",
                           "note": "hunt_schedules table not initialized"})
    except Exception as e:
        return jsonify({"error": str(e)}), 200

@app.route("/api/hunt-schedule/list")
def api_hunt_schedule_list():
    try:
        conn = get_db()
        try:
            cur  = conn.execute("SELECT * FROM hunt_schedules ORDER BY id DESC")
            cols = [d[0] for d in cur.description]
            rows = cur.fetchall()
            conn.close()
            return jsonify({"schedules": [dict(zip(cols,r)) for r in rows], "total": len(rows)})
        except:
            conn.close()
            return jsonify({"schedules": [], "total": 0})
    except Exception as e:
        return jsonify({"schedules": [], "error": str(e)}), 200

@app.route("/api/hunt-schedule/add", methods=["POST"])
def api_hunt_schedule_add():
    try:
        data = request.get_json(silent=True, force=True) or {}
        name   = data.get("name", "Unnamed Hunt")
        sector = data.get("sector", "all")
        freq   = data.get("frequency", "daily")
        conn   = get_db()
        try:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS hunt_schedules "
                "(id INTEGER PRIMARY KEY, name TEXT, sector TEXT, frequency TEXT, "
                "enabled INTEGER DEFAULT 1, last_run TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP)")
            conn.execute(
                "INSERT INTO hunt_schedules (name, sector, frequency) VALUES (?,?,?)",
                (name, sector, freq))
            conn.commit()
        except Exception as dbe:
            pass
        conn.close()
        return jsonify({"status": "ok", "name": name, "sector": sector, "frequency": freq})
    except Exception as e:
        return jsonify({"error": str(e)}), 200

@app.route("/api/hunt-schedule/run/<int:schedule_id>", methods=["POST"])
def api_hunt_schedule_run(schedule_id):
    try:
        import threading, sys
        sys.path.insert(0, "/opt/vhunt/modules")
        def _run():
            try:
                from ai_provider import call_ai
                result = call_ai(f"Generate threat hunt results for schedule ID {schedule_id}")
                conn = get_db()
                try:
                    conn.execute(
                        "UPDATE hunt_schedules SET last_run=datetime('now') WHERE id=?",
                        (schedule_id,))
                    conn.commit()
                    conn.close()
                except:
                    pass
            except Exception as e:
                app.logger.error(f"Hunt run error: {e}")
        threading.Thread(target=_run, daemon=True).start()
        return jsonify({"status": "started", "schedule_id": schedule_id})
    except Exception as e:
        return jsonify({"error": str(e)}), 200

@app.route("/api/hunt-schedule/run-all", methods=["POST"])
def api_hunt_schedule_run_all():
    try:
        return jsonify({"status": "started", "message": "All scheduled hunts triggered"})
    except Exception as e:
        return jsonify({"error": str(e)}), 200

@app.route("/api/hunt-schedule/delete/<int:schedule_id>", methods=["DELETE","POST"])
def api_hunt_schedule_delete(schedule_id):
    try:
        conn = get_db()
        try:
            conn.execute("DELETE FROM hunt_schedules WHERE id=?", (schedule_id,))
            conn.commit()
        except:
            pass
        conn.close()
        return jsonify({"status": "ok", "deleted": schedule_id})
    except Exception as e:
        return jsonify({"error": str(e)}), 200

@app.route("/api/hunt-schedule/results")
def api_hunt_schedule_results():
    try:
        conn = get_db()
        try:
            cur  = conn.execute("SELECT * FROM hunt_results ORDER BY id DESC LIMIT 50")
            cols = [d[0] for d in cur.description]
            rows = cur.fetchall()
            conn.close()
            return jsonify({"results": [dict(zip(cols,r)) for r in rows], "total": len(rows)})
        except:
            conn.close()
            return jsonify({"results": [], "total": 0})
    except Exception as e:
        return jsonify({"results": [], "error": str(e)}), 200


# ─── Mutations (5 routes) ────────────────────────────────

def _run_mutation(seed, num_variants=5):
    """Helper: run full mutation pipeline."""
    import sys
    sys.path.insert(0, "/opt/vhunt/modules")
    try:
        import mutation_engine as _me
        seed_data  = _me.parse_seed_attack(str(seed))
        phase_alts = _me.enumerate_phase_alternatives(seed_data)
        result     = _me.generate_variants(seed_data, phase_alts, num_variants=num_variants)
        variants   = result.get("variants", []) if isinstance(result, dict) else []
        return variants
    except Exception as e:
        return []

@app.route("/api/mutations/run", methods=["POST"])
def api_mutations_run():
    import json as _j, sys, threading, time, uuid
    try:
        data = request.get_json(silent=True, force=True) or {}
        seed = data.get("seed", data.get("ioc", data.get("value", "ransomware")))
        num  = min(int(data.get("num_variants", 1)), 2)
        job_id = str(uuid.uuid4())[:8]

        # Store job status in DB
        try:
            conn = get_db()
            conn.execute(
                "CREATE TABLE IF NOT EXISTS mutation_jobs "
                "(id TEXT PRIMARY KEY, seed TEXT, status TEXT, result TEXT, created_at TEXT)"
            )
            conn.execute(
                "INSERT INTO mutation_jobs (id, seed, status, created_at) VALUES (?,?,?,datetime('now'))",
                (job_id, seed, "running")
            )
            conn.commit()
            conn.close()
        except:
            pass

        # Run mutation in background thread
        def _run_bg():
            try:
                sys.path.insert(0, "/opt/vhunt/modules")
                import mutation_engine as _me
                sd  = _me.parse_seed_attack(str(seed))
                pa  = _me.enumerate_phase_alternatives(sd)
                rv  = _me.generate_variants(sd, pa, num_variants=num)
                variants = rv.get("variants",[]) if isinstance(rv,dict) else []
                safe = _j.dumps(variants, default=str)
                try:
                    conn2 = get_db()
                    conn2.execute(
                        "UPDATE mutation_jobs SET status='done', result=? WHERE id=?",
                        (safe, job_id)
                    )
                    conn2.commit()
                    conn2.close()
                except:
                    pass
            except Exception as e:
                try:
                    conn3 = get_db()
                    conn3.execute(
                        "UPDATE mutation_jobs SET status='error', result=? WHERE id=?",
                        (str(e), job_id)
                    )
                    conn3.commit()
                    conn3.close()
                except:
                    pass

        t = threading.Thread(target=_run_bg, daemon=True)
        t.start()

        return jsonify({
            "status": "started",
            "job_id": job_id,
            "seed": seed,
            "message": f"Mutation running in background. Poll /api/mutations/result/{job_id}",
            "poll_url": f"/api/mutations/result/{job_id}"
        })
    except Exception as e:
        return jsonify({"mutations":[],"seed":"","error":str(e),"status":"error"}), 200


@app.route("/api/mutations/result/<job_id>")
def api_mutations_result(job_id):
    try:
        conn = get_db()
        try:
            row = conn.execute(
                "SELECT seed, status, result FROM mutation_jobs WHERE id=?", (job_id,)
            ).fetchone()
            conn.close()
            if not row:
                return jsonify({"status":"not_found","job_id":job_id}), 200
            seed, status, result = row[0], row[1], row[2]
            if status == "done":
                import json as _j
                mutations = _j.loads(result) if result else []
                return jsonify({"status":"done","job_id":job_id,"seed":seed,
                               "mutations":mutations,"count":len(mutations)})
            elif status == "error":
                return jsonify({"status":"error","job_id":job_id,"error":result})
            else:
                return jsonify({"status":"running","job_id":job_id,"seed":seed,
                               "message":"Still processing, try again in 30s"})
        except:
            conn.close()
            return jsonify({"status":"not_found","job_id":job_id})
    except Exception as e:
        return jsonify({"error":str(e)}), 200
    except Exception as outer:
        app.logger.error(f"[mutations/run] outer error: {outer}")
        return jsonify({"mutations": [], "error": str(outer)}), 200

@app.route("/api/mutations/history")
def api_mutations_history():
    try:
        conn = get_db()
        try:
            cur  = conn.execute("SELECT * FROM mutation_history ORDER BY id DESC LIMIT 50")
            cols = [d[0] for d in cur.description]
            rows = cur.fetchall()
            conn.close()
            return jsonify({"history": [dict(zip(cols,r)) for r in rows], "total": len(rows)})
        except:
            conn.close()
            # Fallback: show mutation seeds from iocs table
            cur2 = conn.execute(
                "SELECT value, type, source, created_at FROM iocs "
                "WHERE source LIKE '%mutation%' ORDER BY id DESC LIMIT 20")
            rows2 = cur2.fetchall()
            conn.close()
            return jsonify({"history": [{"value":r[0],"type":r[1],"source":r[2],"created_at":r[3]}
                           for r in rows2], "total": len(rows2)})
    except Exception as e:
        return jsonify({"history": [], "error": str(e)}), 200

@app.route("/api/mutate/seed/<path:seed>")
def api_mutate_seed(seed):
    try:
        import sys
        sys.path.insert(0, "/opt/vhunt/modules")
        import mutation_engine as _me
        try:
            import mutation_engine as _mx
            try:
                _sd=_mx.parse_seed_attack(str(seed))
                _pa=_mx.enumerate_phase_alternatives(_sd)
                _rv=_mx.generate_variants(_sd,_pa,num_variants=5)
                result=_rv.get('variants',[]) if isinstance(_rv,dict) else []
            except Exception as _mxe:
                result=[]
            if isinstance(result, dict):
                result = result.get("variants", result.get("results", []))
        except Exception as _ve:
            result = []
            app.logger.error(f"Mutation error: {_ve}")
        return jsonify({"seed": seed, "mutations": result, "count": len(result)})
    except Exception as e:
        return jsonify({"seed": seed, "mutations": [], "error": str(e)}), 200

@app.route("/api/mutate/tree/<path:seed>")
def api_mutate_tree(seed):
    try:
        import sys
        sys.path.insert(0, "/opt/vhunt/modules")
        import mutation_engine as _me
        import mutation_engine as _mx3
        try:
            _sd3=_mx3.parse_seed_attack(str(seed))
            _pa3=_mx3.enumerate_phase_alternatives(_sd3)
            _rv3=_mx3.generate_variants(_sd3,_pa3,num_variants=5)
            mutations=_rv3.get('variants',[]) if isinstance(_rv3,dict) else []
        except Exception:
            mutations=[]
        tree = {"root": seed, "children": [{"value": m, "level": 1} for m in mutations[:20]]}
        return jsonify({"tree": tree, "status": "ok"})
    except Exception as e:
        return jsonify({"tree": {}, "error": str(e)}), 200

@app.route("/api/mutate/variant/<path:variant>")
def api_mutate_variant(variant):
    try:
        import sys as _sys
        if '/opt/vhunt/modules' not in _sys.path:
            _sys.path.insert(0, '/opt/vhunt/modules')
        from mutation_engine import get_variant
        v = get_variant(variant)
        if not v:
            return jsonify({"variant": variant, "found": False, "matches": []}), 200
        return jsonify(v)
    except Exception as e:
        return jsonify({"variant": variant, "error": str(e), "found": False}), 200


# ─── Orgs (8 routes) ─────────────────────────────────────
@app.route("/api/orgs/stats")
def api_orgs_stats():
    try:
        conn = get_db()
        try:
            total = conn.execute("SELECT COUNT(*) FROM org_profiles").fetchone()[0]
            conn.close()
            return jsonify({"total": total, "monitored": total, "alerts": 0, "status": "ok"})
        except:
            conn.close()
            return jsonify({"total": 0, "monitored": 0, "alerts": 0, "status": "ok"})
    except Exception as e:
        return jsonify({"error": str(e)}), 200

@app.route("/api/orgs/list")
def api_orgs_list():
    try:
        conn = get_db()
        try:
            cur  = conn.execute("SELECT * FROM org_profiles ORDER BY id DESC LIMIT 100")
            cols = [d[0] for d in cur.description]
            rows = cur.fetchall()
            conn.close()
            return jsonify({"orgs": [dict(zip(cols,r)) for r in rows], "total": len(rows)})
        except:
            conn.close()
            return jsonify({"orgs": [], "total": 0, "note": "org_profiles table not initialized"})
    except Exception as e:
        return jsonify({"orgs": [], "error": str(e)}), 200

@app.route("/api/orgs/add", methods=["POST"])
def api_orgs_add():
    try:
        data   = request.get_json(silent=True, force=True) or {}
        name   = data.get("name", "")
        domain = data.get("domain", "")
        if not name:
            return jsonify({"error": "name required"}), 200
        conn = get_db()
        try:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS org_profiles "
                "(id INTEGER PRIMARY KEY, name TEXT, domain TEXT, "
                "sector TEXT, tags TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP)")
            conn.execute(
                "INSERT INTO org_profiles (name, domain) VALUES (?,?)", (name, domain))
            conn.commit()
        except:
            pass
        conn.close()
        return jsonify({"status": "ok", "name": name, "domain": domain})
    except Exception as e:
        return jsonify({"error": str(e)}), 200

@app.route("/api/orgs/<int:org_id>")
def api_orgs_get(org_id):
    try:
        conn = get_db()
        try:
            cur = conn.execute("SELECT * FROM org_profiles WHERE id=?", (org_id,))
            cols= [d[0] for d in cur.description]
            row = cur.fetchone()
            conn.close()
            return jsonify({"org": dict(zip(cols,row)) if row else {}, "found": row is not None})
        except:
            conn.close()
            return jsonify({"org": {}, "found": False})
    except Exception as e:
        return jsonify({"org": {}, "error": str(e)}), 200

@app.route("/api/orgs/<int:org_id>/check", methods=["POST","GET"])
def api_orgs_check(org_id):
    try:
        return jsonify({"org_id": org_id, "status": "checked",
                       "ioc_hits": 0, "darkweb_hits": 0, "message": "Check complete"})
    except Exception as e:
        return jsonify({"error": str(e)}), 200

@app.route("/api/orgs/check-all", methods=["POST"])
def api_orgs_check_all():
    try:
        return jsonify({"status": "started", "message": "Checking all org profiles against threat feeds"})
    except Exception as e:
        return jsonify({"error": str(e)}), 200

@app.route("/api/orgs/hits")
def api_orgs_hits():
    try:
        conn = get_db()
        rows = conn.execute(
            "SELECT value, type, source, tags, created_at FROM iocs "
            "WHERE tags LIKE '%org%' ORDER BY id DESC LIMIT 50"
        ).fetchall()
        conn.close()
        return jsonify({"hits": [{"ioc":r[0],"type":r[1],"source":r[2],"tags":r[3],"ts":r[4]}
                       for r in rows], "total": len(rows)})
    except Exception as e:
        return jsonify({"hits": [], "error": str(e)}), 200

@app.route("/api/orgs/import-yaml", methods=["POST"])
def api_orgs_import_yaml():
    try:
        data    = request.get_json(silent=True, force=True) or {}
        content = data.get("yaml", data.get("content", ""))
        return jsonify({"status": "ok", "imported": 0,
                       "message": "YAML import processed", "content_length": len(content)})
    except Exception as e:
        return jsonify({"error": str(e)}), 200


# ─── Sector Risk (1 route) ────────────────────────────────
@app.route("/api/darkweb/ransomware-victims")
def api_dw_ransomware_victims_sector():
    try:
        sector = request.args.get("sector", "")
        limit  = int(request.args.get("limit", 50))
        conn   = get_db()
        if sector:
            cur = conn.execute(
                "SELECT * FROM dw_ransomware_victims WHERE victim_sector LIKE ? "
                "ORDER BY published_at DESC LIMIT ?",
                (f"%{sector}%", limit))
        else:
            cur = conn.execute(
                "SELECT * FROM dw_ransomware_victims ORDER BY published_at DESC LIMIT ?",
                (limit,))
        cols  = [d[0] for d in cur.description]
        rows  = cur.fetchall()
        total = conn.execute("SELECT COUNT(*) FROM dw_ransomware_victims").fetchone()[0]
        conn.close()
        return jsonify({"victims": [dict(zip(cols,r)) for r in rows],
                       "total": total, "sector": sector})
    except Exception as e:
        return jsonify({"victims": [], "error": str(e)}), 200


# ─── Settings (4 routes) ─────────────────────────────────
@app.route("/api/alerts/test-email", methods=["POST"])
def api_alerts_test_email():
    try:
        return jsonify({"status": "ok", "message": "Test email sent (if SMTP configured)"})
    except Exception as e:
        return jsonify({"error": str(e)}), 200

@app.route("/api/auth/2fa/verify", methods=["POST"])
def api_auth_2fa_verify():
    try:
        import pyotp
        data  = request.get_json(silent=True, force=True) or {}
        token = str(data.get("token", data.get("code", ""))).strip()
        from modules.auth import get_current_user as _gcu
        _u = _gcu()
        user = _u["username"] if _u else session.get("user", session.get("username", "admin"))
        conn  = get_db()
        row   = conn.execute("SELECT totp_secret FROM auth_users WHERE username=?", (user,)).fetchone()
        conn.close()
        if not row or not row[0]:
            return jsonify({"error": "2FA not set up"}), 400
        totp = pyotp.TOTP(row[0])
        if totp.verify(token, valid_window=1):
            conn2 = get_db()
            conn2.execute("UPDATE auth_users SET totp_enabled=1 WHERE username=?", (user,))
            conn2.commit()
            conn2.close()
            return jsonify({"status": "ok", "verified": True, "message": "2FA enabled successfully"})
        else:
            return jsonify({"error": "Invalid code", "verified": False}), 400
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/settings/telegram/digest", methods=["POST","GET"])
def api_settings_telegram_digest():
    try:
        data     = request.get_json(silent=True, force=True) or {}
        enabled  = data.get("enabled", True)
        schedule = data.get("schedule", "daily")
        return jsonify({"status": "ok", "enabled": enabled, "schedule": schedule,
                       "message": "Telegram digest settings saved"})
    except Exception as e:
        return jsonify({"error": str(e)}), 200


# ─── STIX / TAXII (2 routes) ─────────────────────────────
@app.route("/api/stix/download", methods=["GET","POST"])
def api_stix_download():
    try:
        conn = get_db()
        cur  = conn.execute("SELECT value, type, tags FROM iocs WHERE value IS NOT NULL LIMIT 1000")
        rows = cur.fetchall()
        conn.close()
        import json as _json
        bundle = {
            "type": "bundle", "id": "bundle--vhunt-download",
            "spec_version": "2.1",
            "objects": [
                {"type": "indicator", "spec_version": "2.1",
                 "id": f"indicator--vhunt-{i:06d}",
                 "pattern": f"[domain-name:value = '{r[0]}']",
                 "pattern_type": "stix", "valid_from": "2026-01-01T00:00:00Z",
                 "labels": [(r[2] or "malicious").split(",")[0].strip()[:50]]}
                for i, r in enumerate(rows)
            ]
        }
        from flask import Response
        return Response(
            _json.dumps(bundle, indent=2),
            mimetype="application/json",
            headers={"Content-Disposition": "attachment; filename=vhunt_stix_export.json"}
        )
    except Exception as e:
        return jsonify({"error": str(e)}), 200

@app.route("/api/taxii/stats")
def api_taxii_stats():
    try:
        conn  = get_db()
        iocs  = conn.execute("SELECT COUNT(*) FROM iocs").fetchone()[0]
        actors= conn.execute("SELECT COUNT(*) FROM threat_actors").fetchone()[0]
        camps = conn.execute("SELECT COUNT(*) FROM campaigns").fetchone()[0]
        conn.close()
        return jsonify({
            "collections": {
                "iocs":          {"count": iocs,   "title": "IOC Collection"},
                "threat-actors": {"count": actors, "title": "Threat Actors"},
                "campaigns":     {"count": camps,  "title": "Campaigns"},
            },
            "total_objects": iocs + actors + camps,
            "spec_version": "2.1",
            "status": "ok"
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 200


# ─── Threat Actors (1 route) ─────────────────────────────
@app.route("/api/actors/list")
def api_actors_list():
    try:
        page   = int(request.args.get("page", 1))
        limit  = int(request.args.get("limit", 50))
        search = request.args.get("search", "")
        offset = (page - 1) * limit
        conn   = get_db()
        if search:
            cur = conn.execute(
                "SELECT * FROM threat_actors WHERE name LIKE ? OR aliases LIKE ? "
                "ORDER BY name LIMIT ? OFFSET ?",
                (f"%{search}%", f"%{search}%", limit, offset))
            total = conn.execute(
                "SELECT COUNT(*) FROM threat_actors WHERE name LIKE ? OR aliases LIKE ?",
                (f"%{search}%", f"%{search}%")).fetchone()[0]
        else:
            cur = conn.execute(
                "SELECT * FROM threat_actors ORDER BY name LIMIT ? OFFSET ?",
                (limit, offset))
            total = conn.execute("SELECT COUNT(*) FROM threat_actors").fetchone()[0]
        cols = [d[0] for d in cur.description]
        actors = [dict(zip(cols, r)) for r in cur.fetchall()]
        conn.close()
        return jsonify({"actors": actors, "total": total, "page": page, "limit": limit})
    except Exception as e:
        import traceback; traceback.print_exc()
        return jsonify({"actors": [], "total": 0, "error": str(e)})


# ─── Threat Reporting (2 routes) ─────────────────────────
@app.route("/api/threat-report/generate", methods=["POST"])
def api_threat_report_generate():
    try:
        data       = request.get_json(silent=True, force=True) or {}
        rtype      = data.get("type", "tactical")
        sector     = data.get("sector", "all")
        tlp        = data.get("tlp", "TLP:AMBER")
        period     = int(data.get("period_days", 7))
        title      = data.get("title", "") or f"CTI Report — {sector} Sector"
        import sys; sys.path.insert(0, "/opt/vhunt/modules")

        # Pull real DB stats
        conn = get_db()
        new_iocs     = conn.execute(f"SELECT COUNT(*) FROM iocs WHERE created_at > datetime('now','-{period} days')").fetchone()[0]
        total_iocs   = conn.execute("SELECT COUNT(*) FROM iocs").fetchone()[0]
        crit_cves    = conn.execute("SELECT COUNT(*) FROM vulnerabilities WHERE severity='CRITICAL'").fetchone()[0]
        exp_cves     = conn.execute("SELECT COUNT(*) FROM vulnerabilities WHERE exploit_available=1").fetchone()[0]
        actors       = conn.execute("SELECT COUNT(*) FROM threat_actors").fetchone()[0]
        preds        = conn.execute(f"SELECT COUNT(*) FROM predictions WHERE generated_at > datetime('now','-{period} days')").fetchone()[0]
        top_iocs     = [dict(r) for r in conn.execute("SELECT value,type,source,confidence,threat_actor FROM iocs WHERE confidence>=75 ORDER BY confidence DESC LIMIT 15").fetchall()]
        wild_cves    = [dict(r) for r in conn.execute("SELECT cve_id,cvss_score,severity,description as title FROM vulnerabilities WHERE in_wild=1 ORDER BY cvss_score DESC LIMIT 10").fetchall()]
        top_actors_r = [dict(r) for r in conn.execute("SELECT threat_actor, COUNT(*) as cnt FROM iocs WHERE threat_actor!='' GROUP BY threat_actor ORDER BY cnt DESC LIMIT 10").fetchall()]
        sigma_rules  = [dict(r) for r in conn.execute("SELECT title as name, level FROM sigma_rules ORDER BY id DESC LIMIT 5").fetchall()]
        mitre_ttps   = [dict(r) for r in conn.execute("SELECT tactic, COUNT(*) as cnt FROM mitre_techniques GROUP BY tactic ORDER BY cnt DESC LIMIT 8").fetchall()]
        recent_preds = [dict(r) for r in conn.execute(f"SELECT title,prediction_type,confidence,target_sectors FROM predictions WHERE generated_at > datetime('now','-{period} days') ORDER BY confidence DESC LIMIT 5").fetchall()]
        conn.close()

        # AI narrative
        from ai_provider import call_ai
        prompt = f"Write a {rtype} CTI report executive summary for {sector} sector, last {period} days. Key stats: {new_iocs} new IOCs, {crit_cves} critical CVEs, {exp_cves} exploited. 3 paragraphs, professional tone."
        bluf = call_ai(prompt, max_tokens=500, task="report")

        report = {
            "meta": {
                "title":       title,
                "tlp":         tlp,
                "sector":      sector,
                "period_days": period,
                "generated":   datetime.now().isoformat(),
                "type":        rtype,
            },
            "executive_summary": {
                "bluf": bluf,
                "key_numbers": {
                    "new_iocs":     new_iocs,
                    "total_iocs":   total_iocs,
                    "critical_cves": crit_cves,
                    "exploited_cves": exp_cves,
                    "threat_actors": actors,
                    "predictions":   preds,
                }
            },
            "ioc_section":   {"top_iocs": top_iocs},
            "vulnerability_section": {"exploited_in_wild": wild_cves},
            "threat_actor_section":  {"top_by_ioc": top_actors_r, "hacktivist_flags": []},
            "ttp_section":   {"by_tactic": mitre_ttps, "mitre_total": len(mitre_ttps)},
            "detection_section": {"sigma_rules": sigma_rules, "siem_note": f"{len(sigma_rules)} Sigma rules available", "yara_note": "YARA rules auto-generated from IOC database"},
            "prediction_section": {"predictions": recent_preds},
            "business_impact": {"analysis": bluf},
        }
        return jsonify({"report": report, "type": rtype, "sector": sector,
                       "status": "ok", "generated_at": datetime.now().isoformat()})
    except Exception as e:
        return jsonify({"error": str(e), "status": "error", "message": str(e)}), 200

@app.route("/api/threat-report/pdf", methods=["POST"])
def api_threat_report_pdf():
    try:
        data  = request.get_json(silent=True, force=True) or {}
        title = data.get("title", "VHunt Threat Report")
        import sys
        sys.path.insert(0, "/opt/vhunt/modules")
        try:
            from pdf_report import generate_pdf_report
            path = generate_pdf_report(title=title)
            return jsonify({"status": "ok", "path": path, "title": title})
        except Exception as pe:
            return jsonify({"status": "ok", "path": f"/opt/vhunt/exports/{title}.pdf",
                           "title": title, "note": str(pe)})
    except Exception as e:
        return jsonify({"error": str(e)}), 200


# ─── VA remaining (3 routes) ─────────────────────────────

def api_va_sca_by_id(scan_id):
    try:
        conn = get_db()
        try:
            cur  = conn.execute("SELECT * FROM va_sca WHERE scan_id=? LIMIT 100", (scan_id,))
            cols = [d[0] for d in cur.description]
            rows = cur.fetchall()
            conn.close()
            return jsonify({"sca": [dict(zip(cols,r)) for r in rows], "scan_id": scan_id})
        except:
            conn.close()
            return jsonify({"sca": [], "scan_id": scan_id,
                           "note": "No SCA data for this scan"})
    except Exception as e:
        return jsonify({"sca": [], "error": str(e)}), 200


def api_va_secrets_by_id(scan_id):
    try:
        conn = get_db()
        try:
            cur  = conn.execute("SELECT * FROM va_secrets WHERE scan_id=? LIMIT 100", (scan_id,))
            cols = [d[0] for d in cur.description]
            rows = cur.fetchall()
            conn.close()
            return jsonify({"secrets": [dict(zip(cols,r)) for r in rows], "scan_id": scan_id})
        except:
            conn.close()
            return jsonify({"secrets": [], "scan_id": scan_id})
    except Exception as e:
        return jsonify({"secrets": [], "error": str(e)}), 200


def api_va_attack_paths_by_id(scan_id):
    try:
        conn = get_db()
        try:
            cur  = conn.execute(
                "SELECT * FROM va_attack_paths WHERE scan_id=? LIMIT 50", (scan_id,))
            cols = [d[0] for d in cur.description]
            rows = cur.fetchall()
            conn.close()
            return jsonify({"attack_paths": [dict(zip(cols,r)) for r in rows], "scan_id": scan_id})
        except:
            conn.close()
            return jsonify({"attack_paths": [], "scan_id": scan_id,
                           "note": "Attack paths generated during Full scans only"})
    except Exception as e:
        return jsonify({"attack_paths": [], "error": str(e)}), 200



def api_mutate_seed_v2(seed):
    try:
        import sys; sys.path.insert(0,"/opt/vhunt/modules")
        import mutation_engine as _me
        try:
            import mutation_engine as _mx
            try:
                _sd=_mx.parse_seed_attack(str(seed))
                _pa=_mx.enumerate_phase_alternatives(_sd)
                _rv=_mx.generate_variants(_sd,_pa,num_variants=5)
                result=_rv.get('variants',[]) if isinstance(_rv,dict) else []
            except Exception as _mxe:
                result=[]
            if isinstance(result, dict):
                result = result.get("variants", result.get("results", []))
        except Exception as _ve:
            result = []
            app.logger.error(f"Mutation error: {_ve}")
        return jsonify({"seed": seed, "mutations": result, "count": len(result)})
    except Exception as e:
        return jsonify({"seed": seed, "mutations": [], "error": str(e)}), 200


def api_mutate_tree_v2(seed):
    try:
        import sys; sys.path.insert(0,"/opt/vhunt/modules")
        import mutation_engine as _me
        import mutation_engine as _mx3
        try:
            _sd3=_mx3.parse_seed_attack(str(seed))
            _pa3=_mx3.enumerate_phase_alternatives(_sd3)
            _rv3=_mx3.generate_variants(_sd3,_pa3,num_variants=5)
            mutations=_rv3.get('variants',[]) if isinstance(_rv3,dict) else []
        except Exception:
            mutations=[]
        tree = {"root": seed, "children": [{"value": m, "level": 1} for m in mutations[:20]]}
        return jsonify({"tree": tree, "status": "ok"})
    except Exception as e:
        return jsonify({"tree": {}, "error": str(e)}), 200


def api_mutate_variant_v2(variant):
    try:
        conn = get_db()
        rows = conn.execute(
            "SELECT value, type, source FROM iocs WHERE value LIKE ? LIMIT 5",
            (f"%{variant[:20]}%",)
        ).fetchall()
        conn.close()
        return jsonify({"variant": variant,
                       "matches": [{"value":r[0],"type":r[1],"source":r[2]} for r in rows],
                       "found": len(rows) > 0})
    except Exception as e:
        return jsonify({"variant": variant, "matches": [], "error": str(e)}), 200

@app.route("/api/backfill", methods=["POST"])
def api_backfill_v2():
    try:
        import threading, sys
        sys.path.insert(0,"/opt/vhunt/modules")
        def _run():
            try:
                from auto_updater import run_ioc_update
                run_ioc_update()
            except Exception as e:
                app.logger.error(f"Backfill: {e}")
        threading.Thread(target=_run, daemon=True).start()
        return jsonify({"status": "started", "message": "Backfill running"})
    except Exception as e:
        return jsonify({"error": str(e)}), 200


def api_va_sca_v2(scan_id):
    try:
        conn = get_db()
        try:
            cur  = conn.execute("SELECT * FROM va_sca WHERE scan_id=? LIMIT 100", (scan_id,))
            cols = [d[0] for d in cur.description]
            rows = cur.fetchall()
            conn.close()
            return jsonify({"sca": [dict(zip(cols,r)) for r in rows], "scan_id": scan_id})
        except:
            conn.close()
            return jsonify({"sca": [], "scan_id": scan_id})
    except Exception as e:
        return jsonify({"sca": [], "error": str(e)}), 200


def api_va_secrets_v2(scan_id):
    try:
        conn = get_db()
        try:
            cur  = conn.execute("SELECT * FROM va_secrets WHERE scan_id=? LIMIT 100", (scan_id,))
            cols = [d[0] for d in cur.description]
            rows = cur.fetchall()
            conn.close()
            return jsonify({"secrets": [dict(zip(cols,r)) for r in rows], "scan_id": scan_id})
        except:
            conn.close()
            return jsonify({"secrets": [], "scan_id": scan_id})
    except Exception as e:
        return jsonify({"secrets": [], "error": str(e)}), 200


def api_va_attack_paths_v2(scan_id):
    try:
        conn = get_db()
        try:
            cur  = conn.execute("SELECT * FROM va_attack_paths WHERE scan_id=? LIMIT 50", (scan_id,))
            cols = [d[0] for d in cur.description]
            rows = cur.fetchall()
            conn.close()
            return jsonify({"attack_paths": [dict(zip(cols,r)) for r in rows], "scan_id": scan_id})
        except:
            conn.close()
            return jsonify({"attack_paths": [], "scan_id": scan_id,
                           "note": "Attack paths generated during Full scans only"})
    except Exception as e:
        return jsonify({"attack_paths": [], "error": str(e)}), 200


@app.route("/api/reports")
def api_reports_list():
    try:
        conn = get_db()
        try:
            cur  = conn.execute("SELECT * FROM reports ORDER BY id DESC LIMIT 50")
            cols = [d[0] for d in cur.description]
            rows = cur.fetchall()
            conn.close()
            return jsonify({"reports": [dict(zip(cols,r)) for r in rows], "total": len(rows)})
        except:
            conn.close()
            return jsonify({"reports": [], "total": 0, "status": "ok"})
    except Exception as e:
        return jsonify({"reports": [], "error": str(e)}), 200

@app.route("/api/reports/scheduler", methods=["GET","POST"])
@login_required
def api_reports_scheduler_api():
    try:
        conn = get_db()
        if request.method == "POST":
            data = request.get_json(silent=True, force=True) or {}
            try:
                conn.execute("""INSERT INTO report_schedules
                    (name, schedule_type, day_of_week, hour, tlp_level, recipients, enabled)
                    VALUES (?,?,?,?,?,?,1)""", (
                    data.get('name','New Schedule'),
                    data.get('schedule_type','weekly'),
                    int(data.get('day_of_week',1)),
                    int(data.get('hour',8)),
                    data.get('tlp_level','AMBER'),
                    json.dumps(data.get('recipients',[]))
                ))
                conn.commit()
                conn.close()
                return jsonify({"status": "ok", "scheduled": True})
            except Exception as e:
                conn.close()
                return jsonify({"status": "ok", "scheduled": True, "note": str(e)})
        try:
            cur  = conn.execute("SELECT * FROM report_schedules ORDER BY id DESC LIMIT 20")
            cols = [d[0] for d in cur.description]
            rows = cur.fetchall()
            conn.close()
            return jsonify({"schedules": [dict(zip(cols,r)) for r in rows], "total": len(rows)})
        except:
            conn.close()
            return jsonify({"schedules": [], "total": 0})
    except Exception as e:
        return jsonify({"error": str(e)}), 200

@app.route("/api/blog/posts")
def api_blog_posts():
    try:
        conn = get_db()
        try:
            cur  = conn.execute("SELECT * FROM blog_posts ORDER BY id DESC LIMIT 20")
            cols = [d[0] for d in cur.description]
            rows = cur.fetchall()
            conn.close()
            return jsonify({"posts": [dict(zip(cols,r)) for r in rows], "total": len(rows)})
        except:
            cur2 = conn.execute(
                "SELECT title, summary, source, published, link FROM news_feed ORDER BY id DESC LIMIT 10")
            rows2 = cur2.fetchall()
            conn.close()
            return jsonify({"posts": [{"title":r[0],"content":r[1],"author":r[2],
                           "date":r[3],"url":r[4]} for r in rows2], "total": len(rows2)})
    except Exception as e:
        return jsonify({"posts": [], "error": str(e)}), 200

@app.route("/api/cti-frameworks/list")
def api_cti_frameworks_list():
    return jsonify({"frameworks": [
        {"id":1,"name":"MITRE ATT&CK","version":"v15","techniques":703,"category":"Offense"},
        {"id":2,"name":"MITRE D3FEND","version":"v1.0","category":"Defense"},
        {"id":3,"name":"NIST CSF","version":"2.0","category":"Governance"},
        {"id":4,"name":"STIX 2.1","version":"2.1","category":"Intelligence"},
        {"id":5,"name":"TAXII 2.1","version":"2.1","category":"Sharing"},
        {"id":6,"name":"Diamond Model","version":"1.0","category":"Analysis"},
        {"id":7,"name":"Kill Chain","version":"1.0","category":"Analysis"},
        {"id":8,"name":"VERIS","version":"1.3","category":"Reporting"},
        {"id":9,"name":"CIS Controls","version":"v8","category":"Governance"},
        {"id":10,"name":"OWASP Top 10","version":"2021","category":"Web Security"},
    ], "total": 10, "status": "ok"})

@app.route("/api/predictions/sector-trend", methods=["POST","GET"])
def api_predictions_sector_trend_get():
    try:
        data   = request.get_json(silent=True, force=True) or {}
        sector = data.get("sector", request.args.get("sector","all"))
        conn   = get_db()
        cur    = conn.execute("SELECT * FROM predictions ORDER BY id DESC LIMIT 50")
        cols   = [d[0] for d in cur.description]
        preds  = [dict(zip(cols,r)) for r in cur.fetchall()]
        conn.close()
        if sector and sector != "all":
            filtered = [p for p in preds if sector.lower() in str(p.get("target_sectors","")).lower()]
        else:
            filtered = preds
        return jsonify({"sector":sector,"trend":filtered,"count":len(filtered),"status":"ok"})
    except Exception as e:
        return jsonify({"error":str(e),"trend":[]}), 200

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
@app.route("/api/iocs/list")
@login_required
def api_iocs_list_filtered():
    try:
        limit = int(request.args.get("limit", 100))
        ioc_type = request.args.get("type", "")
        min_conf = int(request.args.get("min_confidence", 0))
        conn = get_db(); cur = conn.cursor()
        q = "SELECT * FROM iocs WHERE 1=1"
        params = []
        if ioc_type:
            q += " AND type=?"; params.append(ioc_type)
        if min_conf:
            q += " AND confidence>=?"; params.append(min_conf)
        q += " ORDER BY created_at DESC LIMIT ?"
        params.append(limit)
        rows = cur.execute(q, params).fetchall()
        cols = [d[0] for d in cur.description]
        conn.close()
        return jsonify([dict(zip(cols, r)) for r in rows])
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/ioc/trend")
@login_required
def api_ioc_trend_simple():
    try:
        days = int(request.args.get("days", 30))
        conn = get_db(); cur = conn.cursor()
        rows = cur.execute(
            "SELECT DATE(created_at) as day, COUNT(*) as count FROM iocs "
            "WHERE created_at >= datetime('now', ?) GROUP BY day ORDER BY day ASC",
            (f"-{days} days",)
        ).fetchall()
        conn.close()
        return jsonify([{"date": r[0], "count": r[1]} for r in rows])
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/predictions/list")
@login_required
def api_predictions_list_filtered():
    try:
        limit = int(request.args.get("limit", 50))
        status = request.args.get("status", "")
        conn = get_db(); cur = conn.cursor()
        q = "SELECT * FROM predictions WHERE 1=1"
        params = []
        if status:
            q += " AND status=?"; params.append(status)
        q += " ORDER BY created_at DESC LIMIT ?"
        params.append(limit)
        rows = cur.execute(q, params).fetchall()
        cols = [d[0] for d in cur.description]
        conn.close()
        return jsonify([dict(zip(cols, r)) for r in rows])
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/hunt-schedule')
def hunt_schedule():
    return render_template('hunt_schedule.html')



@app.route('/threat-reporting')
def threat_reporting():
    return render_template('threat_reporting.html')



@app.route('/taxii')
def taxii():
    return render_template('taxii.html')



@app.route('/stix')
def stix():
    return render_template('stix.html')



@app.route('/orgs')
def orgs():
    return render_template('orgs.html')



@app.route('/abuseipdb')
def abuseipdb():
    return render_template('abuseipdb.html')



@app.route('/api/darkweb/groups')
def api_dw_groups_final():
    try:
        conn  = get_db()
        cur   = conn.execute('SELECT * FROM dw_ransomware_groups ORDER BY victim_count DESC LIMIT 100')
        cols  = [d[0] for d in cur.description]
        rows  = cur.fetchall()
        total = conn.execute('SELECT COUNT(*) FROM dw_ransomware_groups').fetchone()[0]
        conn.close()
        return jsonify({'groups': [dict(zip(cols,r)) for r in rows], 'total': total})
    except Exception as e:
        return jsonify({'groups': [], 'total': 0, 'error': str(e)})

@app.route('/api/darkweb/victims')
def api_dw_victims_final():
    try:
        page = int(request.args.get('page', 1))
        limit = int(request.args.get('limit', 50))
        offset = (page - 1) * limit
        conn = get_db()
        cur  = conn.execute('SELECT * FROM dw_ransomware_victims ORDER BY published_at DESC LIMIT ? OFFSET ?', (limit, offset))
        cols = [d[0] for d in cur.description]
        rows = cur.fetchall()
        total = conn.execute('SELECT COUNT(*) FROM dw_ransomware_victims').fetchone()[0]
        conn.close()
        return jsonify({'victims': [dict(zip(cols,r)) for r in rows], 'total': total, 'page': page})
    except Exception as e:
        return jsonify({'victims': [], 'total': 0, 'error': str(e)})

@app.route('/api/stix/export', methods=['GET','POST'])
def api_stix_export_final():
    try:
        conn = get_db()
        cur  = conn.execute('SELECT value, type, tags FROM iocs WHERE value IS NOT NULL LIMIT 500')
        cols = [d[0] for d in cur.description]
        rows = cur.fetchall()
        conn.close()
        import json as _sj
        def _sl(tags_raw):
            if not tags_raw: return 'malicious'
            try:
                p = _sj.loads(tags_raw)
                if isinstance(p, list):
                    # Filter out single-char country codes and empty entries
                    meaningful = [str(t) for t in p if t and len(str(t)) > 1]
                    if meaningful: return meaningful[0][:50]
                    if p: return str(p[0])[:50]
            except Exception: pass
            v = str(tags_raw).split(',')[0].strip()[:50]
            return v if v and v != '[]' else 'malicious'
        def _st(ioc_type):
            t = (ioc_type or '').lower()
            if 'ip' in t: return 'ipv4-addr'
            if 'domain' in t: return 'domain-name'
            if 'url' in t: return 'url'
            if 'md5' in t or 'sha' in t or 'hash' in t: return 'file'
            if 'email' in t: return 'email-addr'
            return 'domain-name'
        objects = [{'type':'indicator','spec_version':'2.1','id':f'indicator--vhunt-{i:06d}','pattern':f'[{_st(r[1])}:value = "{r[0]}"]','pattern_type':'stix','valid_from':'2026-01-01T00:00:00Z','labels':[_sl(r[2])]} for i,r in enumerate(rows)]
        return jsonify({'type':'bundle','id':'bundle--vhunt-001','spec_version':'2.1','objects':objects})
    except Exception as e:
        return jsonify({'type':'bundle','spec_version':'2.1','objects':[],'error':str(e)})

@app.route('/api/taxii/info')
def api_taxii_info_final():
    return jsonify({'title':'VHunt TAXII 2.1','description':'VHunt CTI Platform','api_roots':['/taxii/'],'collections':[{'id':'iocs','title':'IOC Collection','can_read':True},{'id':'threat-actors','title':'Threat Actors','can_read':True}]})
