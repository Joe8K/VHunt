"""
V Hunt — Alert Rules Engine v3.0
Configurable rules: "alert when confidence > 80 AND sector = Finance"
Supports: Telegram, Email SMTP, Slack, Webhook, PagerDuty
"""
import sqlite3, json, requests, os, smtplib, time, threading
from datetime import datetime, timezone
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

DB = "/opt/vhunt/data/vhunt.db"

def get_db():
    conn = sqlite3.connect(DB, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn

def _now(): return datetime.now(timezone.utc).isoformat()
def _env(k, d=""): return os.getenv(k, d)

# ── Action dispatchers ────────────────────────────────────────
def dispatch_telegram(message: str) -> bool:
    token   = _env("TELEGRAM_BOT_TOKEN")
    chat_id = _env("TELEGRAM_CHAT_ID")
    if not token or not chat_id: return False
    try:
        r = requests.post(f"https://api.telegram.org/bot{token}/sendMessage",
            json={"chat_id":chat_id,"text":message[:4096],"parse_mode":"HTML"},timeout=10)
        return r.status_code == 200
    except: return False

def dispatch_email(subject: str, body: str) -> bool:
    smtp_host = _env("SMTP_HOST","")
    smtp_port = int(_env("SMTP_PORT","587"))
    smtp_user = _env("SMTP_USER","")
    smtp_pass = _env("SMTP_PASS","")
    smtp_to   = _env("SMTP_TO","")
    if not all([smtp_host, smtp_user, smtp_pass, smtp_to]): return False
    try:
        msg = MIMEMultipart("alternative")
        msg["Subject"] = f"[V Hunt Alert] {subject}"
        msg["From"]    = smtp_user
        msg["To"]      = smtp_to
        msg.attach(MIMEText(body, "html"))
        with smtplib.SMTP(smtp_host, smtp_port, timeout=15) as s:
            s.starttls()
            s.login(smtp_user, smtp_pass)
            s.sendmail(smtp_user, smtp_to, msg.as_string())
        return True
    except Exception as e:
        print(f"[AlertEngine] Email error: {e}")
        return False

def dispatch_slack(message: str, webhook_url: str = "") -> bool:
    url = webhook_url or _env("SLACK_WEBHOOK_URL","")
    if not url: return False
    try:
        r = requests.post(url, json={"text": message[:3000]}, timeout=10)
        return r.status_code == 200
    except: return False

def dispatch_webhook(url: str, payload: dict, secret: str = "") -> bool:
    headers = {"Content-Type": "application/json"}
    if secret:
        import hmac, hashlib
        sig = hmac.new(secret.encode(), json.dumps(payload).encode(), hashlib.sha256).hexdigest()
        headers["X-VHunt-Signature"] = sig
    try:
        r = requests.post(url, json=payload, headers=headers, timeout=10)
        return r.status_code in (200, 201, 204)
    except: return False

def dispatch_pagerduty(summary: str, severity: str = "critical") -> bool:
    key = _env("PAGERDUTY_ROUTING_KEY","")
    if not key: return False
    try:
        r = requests.post("https://events.pagerduty.com/v2/enqueue",
            json={"routing_key":key,"event_action":"trigger",
                  "payload":{"summary":summary,"severity":severity.lower(),
                             "source":"V Hunt CTI Platform",
                             "timestamp":_now()}},timeout=10)
        return r.status_code == 202
    except: return False

# ── Rule evaluation engine ────────────────────────────────────
def evaluate_condition(condition: dict, event: dict) -> bool:
    """Evaluate a single condition against an event."""
    field    = condition.get("field","")
    operator = condition.get("operator","eq")
    value    = condition.get("value","")
    event_val= event.get(field, "")
    try:
        if operator == "eq":       return str(event_val).lower() == str(value).lower()
        elif operator == "neq":    return str(event_val).lower() != str(value).lower()
        elif operator == "gt":     return float(event_val) > float(value)
        elif operator == "gte":    return float(event_val) >= float(value)
        elif operator == "lt":     return float(event_val) < float(value)
        elif operator == "lte":    return float(event_val) <= float(value)
        elif operator == "contains": return str(value).lower() in str(event_val).lower()
        elif operator == "in":     return str(event_val).lower() in [v.lower() for v in (value if isinstance(value,list) else [value])]
        elif operator == "regex":
            import re; return bool(re.search(str(value), str(event_val), re.IGNORECASE))
    except: return False
    return False

def evaluate_rule(rule: dict, event: dict) -> bool:
    """Evaluate all conditions (AND logic)."""
    try:
        conditions = json.loads(rule.get("conditions","[]"))
        if not conditions: return False
        return all(evaluate_condition(c, event) for c in conditions)
    except: return False

def fire_rule(rule: dict, event: dict):
    """Execute all actions for a triggered rule."""
    try:
        actions  = json.loads(rule.get("actions","[]"))
        rule_name= rule.get("name","Unknown Rule")
        msg = f"🚨 <b>V Hunt Alert: {rule_name}</b>\n\n"
        for k, v in event.items():
            msg += f"• <b>{k}:</b> {str(v)[:100]}\n"
        for action in actions:
            atype = action.get("type","")
            if atype == "telegram":   dispatch_telegram(msg)
            elif atype == "email":    dispatch_email(rule_name, msg)
            elif atype == "slack":    dispatch_slack(msg, action.get("webhook_url",""))
            elif atype == "webhook":  dispatch_webhook(action.get("url",""), event, action.get("secret",""))
            elif atype == "pagerduty":dispatch_pagerduty(f"{rule_name}: {event}", event.get("severity","critical"))
        # Update rule trigger count
        conn = get_db(); c = conn.cursor()
        # Cooldown check — skip if fired within cooldown_minutes
        row = c.execute(
            "SELECT last_trigger, cooldown_minutes FROM alert_rules WHERE id=?",
            (rule["id"],)
        ).fetchone()
        if row and row[0] and row[1]:
            from datetime import datetime, timezone
            try:
                last = datetime.fromisoformat(row[0].replace("Z","+00:00"))
                now  = datetime.now(timezone.utc)
                diff = (now - last).total_seconds() / 60
                if diff < (row[1] or 30):
                    return  # still in cooldown
            except:
                pass
        c.execute("UPDATE alert_rules SET triggered=triggered+1, last_trigger=? WHERE id=?",
                  (_now(), rule.get("id")))
        conn.commit(); conn.close()
        print(f"[AlertEngine] Rule fired: {rule_name}")
    except Exception as e:
        print(f"[AlertEngine] Fire error: {e}")

def check_alert_rules(event_type: str, event_data: dict):
    """Check all enabled rules against an event."""
    try:
        conn = get_db(); c = conn.cursor()
        rules = c.execute(
            "SELECT * FROM alert_rules WHERE enabled=1",
        ).fetchall()
        conn.close()
        event = {"event_type": event_type, **event_data}
        for rule in rules:
            # Cooldown check
            try:
                from datetime import datetime as _dt, timezone as _tz
                last = rule.get("last_trigger", "")
                cd   = int(rule.get("cooldown_minutes") or 30)
                if last:
                    last_dt = _dt.fromisoformat(last.replace("Z","+00:00"))
                    diff    = (_dt.now(_tz.utc) - last_dt).total_seconds() / 60
                    if diff < cd:
                        continue
            except Exception:
                pass
            if evaluate_rule(dict(rule), event):
                fire_rule(dict(rule), event)
    except Exception as e:
        print(f"[AlertEngine] Check error: {e}")

def add_rule(name, conditions, actions):
    """Add a new alert rule."""
    conn = get_db(); c = conn.cursor()
    c.execute("""INSERT INTO alert_rules (name,conditions,actions,enabled,created_at)
        VALUES (?,?,?,1,?)""",
        (name, json.dumps(conditions), json.dumps(actions), _now()))
    rid = c.lastrowid; conn.commit(); conn.close()
    return rid

def get_rules():
    conn = get_db(); c = conn.cursor()
    rows = [dict(r) for r in c.execute("SELECT * FROM alert_rules ORDER BY created_at DESC").fetchall()]
    conn.close()
    for r in rows:
        try: r["conditions"] = json.loads(r["conditions"])
        except: pass
        try: r["actions"]    = json.loads(r["actions"])
        except: pass
    return rows

def seed_default_rules():
    """Create default alert rules if none exist."""
    conn = get_db(); c = conn.cursor()
    count = c.execute("SELECT COUNT(*) FROM alert_rules").fetchone()[0]
    conn.close()
    if count > 0: return
    default_rules = [
        ("Critical IOC — High Confidence",
         [{"field":"confidence","operator":"gte","value":"85"},
          {"field":"severity","operator":"eq","value":"CRITICAL"}],
         [{"type":"telegram"},{"type":"email"}]),
        ("Finance Sector Prediction",
         [{"field":"target_sectors","operator":"contains","value":"Finance"},
          {"field":"prediction_type","operator":"eq","value":"CRITICAL"}],
         [{"type":"telegram"}]),
        ("Ransomware New Victim",
         [{"field":"event_type","operator":"eq","value":"ransomware_victim"}],
         [{"type":"telegram"},{"type":"slack"}]),
        ("High CVSS CVE",
         [{"field":"cvss_score","operator":"gte","value":"9.0"}],
         [{"type":"telegram"}]),
    ]
    for name, conds, acts in default_rules:
        add_rule(name, conds, acts)
    print("[AlertEngine] Default rules created")

# ── Webhook management ────────────────────────────────────────
def add_webhook(name, url, events, secret=""):
    conn = get_db(); c = conn.cursor()
    c.execute("""INSERT INTO webhooks (name,url,secret,events,enabled,created_at)
        VALUES (?,?,?,?,1,?)""",
        (name, url, secret, json.dumps(events), _now()))
    wid = c.lastrowid; conn.commit(); conn.close()
    return wid

def fire_webhooks(event_type: str, payload: dict):
    try:
        conn = get_db(); c = conn.cursor()
        hooks = c.execute("SELECT * FROM webhooks WHERE enabled=1").fetchall()
        conn.close()
        for hook in hooks:
            events = json.loads(hook["events"] or "[]")
            if not events or event_type in events or "*" in events:
                ok = dispatch_webhook(hook["url"], {"event": event_type, **payload},
                                      hook.get("secret",""))
                if ok:
                    conn2 = get_db(); c2 = conn2.cursor()
                    c2.execute("UPDATE webhooks SET last_fired=?,fire_count=fire_count+1 WHERE id=?",
                               (_now(), hook["id"]))
                    conn2.commit(); conn2.close()
    except Exception as e:
        print(f"[AlertEngine] Webhook error: {e}")

def _auto_watcher():
    """Background: check new IOCs/predictions against rules every 3 minutes."""
    import time
    seed_default_rules()
    time.sleep(30)
    last_ioc_id  = 0
    last_pred_id = 0
    while True:
        try:
            conn = get_db(); c = conn.cursor()
            # Check new critical IOCs
            new_iocs = c.execute("""SELECT id,value,type,malware_family,confidence,severity
                FROM iocs WHERE id>? AND confidence>=70 ORDER BY id LIMIT 20""",
                (last_ioc_id,)).fetchall()
            for ioc in new_iocs:
                event = dict(ioc)
                check_alert_rules("ioc", event)
                fire_webhooks("ioc", event)
                last_ioc_id = max(last_ioc_id, ioc["id"])
            # Check new predictions
            new_preds = c.execute("""SELECT id,title,prediction_type,confidence,
                target_sectors,risk_score FROM predictions WHERE id>?
                ORDER BY id LIMIT 10""", (last_pred_id,)).fetchall()
            for pred in new_preds:
                event = dict(pred)
                check_alert_rules("prediction", event)
                fire_webhooks("prediction", event)
                last_pred_id = max(last_pred_id, pred["id"])
            conn.close()
        except Exception as e:
            print(f"[AlertEngine] Watcher error: {e}")
        time.sleep(180)

def start_alert_engine():
    t = threading.Thread(target=_auto_watcher, daemon=True, name="VHuntAlertEngine")
    t.start()
    print("[AlertEngine] Alert rules engine started")
