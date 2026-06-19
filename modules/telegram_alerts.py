"""
V Hunt — Telegram Alert System
Sends real-time alerts to Telegram for:
- Critical IOCs (confidence > 80)
- New predictions (CRITICAL/HIGH)
- Ransomware victims (new)
- Kill chain events
- VA critical findings
- Daily digest

Setup:
1. Create bot via @BotFather → get token
2. Get your chat_id: message your bot, then visit:
   https://api.telegram.org/bot<TOKEN>/getUpdates
3. Add to /opt/vhunt/.env:
   TELEGRAM_BOT_TOKEN=your_token
   TELEGRAM_CHAT_ID=your_chat_id
   TELEGRAM_ALERTS_ENABLED=true
"""
import json, os, sqlite3, threading, time, requests
from datetime import datetime, timezone, timedelta
from typing import Optional, List, Dict

DB  = "/opt/vhunt/data/vhunt.db"

def _get_config():
    token   = os.getenv("TELEGRAM_BOT_TOKEN", "")
    chat_id = os.getenv("TELEGRAM_CHAT_ID", "")
    enabled = os.getenv("TELEGRAM_ALERTS_ENABLED", "false").lower() == "true"
    return token, chat_id, enabled

def _now():
    return datetime.now(timezone.utc).isoformat()

def get_db():
    conn = sqlite3.connect(DB, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn

# ── Core send function ────────────────────────────────────────────────────────
def send_message(text: str, parse_mode: str = "HTML", disable_preview: bool = True) -> bool:
    """Send a message to Telegram."""
    token, chat_id, enabled = _get_config()
    if not enabled or not token or not chat_id:
        print(f"[TG] Alert not sent (disabled or no config): {text[:60]}")
        return False
    try:
        r = requests.post(
            f"https://api.telegram.org/bot{token}/sendMessage",
            json={
                "chat_id":                  chat_id,
                "text":                     text[:4096],
                "parse_mode":               parse_mode,
                "disable_web_page_preview": disable_preview,
            },
            timeout=10
        )
        if r.status_code == 200:
            print(f"[TG] Alert sent: {text[:60]}")
            return True
        else:
            print(f"[TG] Send failed: {r.status_code} {r.text[:100]}")
            return False
    except Exception as e:
        print(f"[TG] Send error: {e}")
        return False

def send_photo(image_url: str, caption: str = "") -> bool:
    """Send a photo/chart to Telegram."""
    token, chat_id, enabled = _get_config()
    if not enabled or not token or not chat_id:
        return False
    try:
        r = requests.post(
            f"https://api.telegram.org/bot{token}/sendPhoto",
            json={"chat_id": chat_id, "photo": image_url, "caption": caption[:1024]},
            timeout=10
        )
        return r.status_code == 200
    except Exception:
        return False

# ── Alert formatters ──────────────────────────────────────────────────────────
def alert_critical_ioc(ioc: Dict) -> bool:
    """Alert on high-confidence IOC."""
    severity_emoji = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡"}.get(ioc.get("severity",""), "⚪")
    text = f"""🚨 <b>V Hunt — Critical IOC Detected</b>

{severity_emoji} <b>Type:</b> {ioc.get('type','').upper()}
📌 <b>Value:</b> <code>{ioc.get('value','')[:100]}</code>
🦠 <b>Malware:</b> {ioc.get('malware_family','Unknown')}
📊 <b>Confidence:</b> {ioc.get('confidence',0)}%
🎯 <b>Threat Actor:</b> {ioc.get('threat_actor','Unknown')}
📡 <b>Source:</b> {ioc.get('source','Unknown')}
🕐 <b>Time:</b> {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}

🔗 <a href="http://localhost:5000/iocs">View in V Hunt</a>"""
    return send_message(text)

def alert_new_prediction(pred: Dict) -> bool:
    """Alert on new high-risk prediction."""
    level_emoji = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡"}.get(pred.get("prediction_type",""), "⚪")
    sectors = pred.get("target_sectors", [])
    if isinstance(sectors, str):
        try: sectors = json.loads(sectors)
        except: sectors = [sectors]
    regions = pred.get("target_regions", [])
    if isinstance(regions, str):
        try: regions = json.loads(regions)
        except: regions = [regions]
    text = f"""🎯 <b>V Hunt — New Attack Prediction</b>

{level_emoji} <b>{pred.get('title','New Prediction')[:100]}</b>

📊 <b>Confidence:</b> {pred.get('confidence',0)}%
⚠️ <b>Risk Score:</b> {pred.get('risk_score',0)}/100
🏭 <b>Sectors:</b> {', '.join(sectors[:3]) if sectors else 'Unknown'}
🌍 <b>Regions:</b> {', '.join(regions[:3]) if regions else 'Unknown'}
📡 <b>Velocity:</b> {pred.get('velocity_signal','N/A')}
🕵️ <b>Dark Web:</b> {(pred.get('darkweb_signal','') or 'None')[:60]}

💡 {(pred.get('reasoning','') or '')[:200]}

🔗 <a href="http://localhost:5000/predictions">View in V Hunt</a>"""
    return send_message(text)

def alert_ransomware_victim(victim: Dict) -> bool:
    """Alert on new ransomware victim."""
    text = f"""☠️ <b>V Hunt — New Ransomware Victim</b>

🏴‍☠️ <b>Group:</b> {victim.get('group_name','Unknown')}
🏢 <b>Victim:</b> {victim.get('victim_name','Unknown')}
🏭 <b>Sector:</b> {victim.get('victim_sector','Unknown')}
🌍 <b>Country:</b> {victim.get('victim_country','Unknown')}
📅 <b>Published:</b> {victim.get('published_at','Unknown')}
📝 <b>Details:</b> {(victim.get('description','') or '')[:150]}

🔗 <a href="http://localhost:5000/darkweb-v2">View in V Hunt</a>"""
    return send_message(text)

def alert_kill_chain_event(event: Dict) -> bool:
    """Alert on kill chain event detection."""
    text = f"""⚔️ <b>V Hunt — Kill Chain Event</b>

🎯 <b>Phase:</b> {event.get('phase','Unknown')}
🔧 <b>Technique:</b> {event.get('technique','Unknown')}
🏢 <b>Target:</b> {event.get('target','Unknown')}
⚠️ <b>Severity:</b> {event.get('severity','HIGH')}
📋 <b>Details:</b> {(event.get('description','') or '')[:150]}
🕐 <b>Time:</b> {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}

🔗 <a href="http://localhost:5000/predictions">View in V Hunt</a>"""
    return send_message(text)

def alert_va_critical(finding: Dict, target: str) -> bool:
    """Alert on critical VA finding."""
    text = f"""🔓 <b>V Hunt — Critical Vulnerability Found</b>

🎯 <b>Target:</b> {target}
🔴 <b>Finding:</b> {finding.get('title','')[:100]}
📊 <b>CVSS:</b> {finding.get('cvss4_score',0)}
🦠 <b>CVE:</b> {finding.get('cve_id','N/A')}
💀 <b>Exploited in Wild:</b> {'YES ⚠️' if finding.get('in_wild') else 'No'}
🛠️ <b>Fix:</b> {(finding.get('remediation','') or '')[:100]}

🔗 <a href="http://localhost:5000/va">View in V Hunt</a>"""
    return send_message(text)

def alert_threat_actor_activity(actor: str, sector: str, ioc_count: int) -> bool:
    """Alert on elevated threat actor activity."""
    text = f"""👤 <b>V Hunt — Threat Actor Activity Spike</b>

🎭 <b>Actor:</b> {actor}
🏭 <b>Target Sector:</b> {sector}
📈 <b>New IOCs:</b> {ioc_count} in last hour
⚠️ <b>Status:</b> ELEVATED ACTIVITY

🔗 <a href="http://localhost:5000/graph">View Threat Graph</a>"""
    return send_message(text)

# ── Daily digest ──────────────────────────────────────────────────────────────
def send_daily_digest() -> bool:
    """Send daily threat intelligence digest."""
    try:
        conn = get_db()
        c    = conn.cursor()
        # Stats for last 24h
        new_iocs    = c.execute("SELECT COUNT(*) FROM iocs WHERE created_at > datetime('now','-24 hours')").fetchone()[0]
        new_preds   = c.execute("SELECT COUNT(*) FROM predictions WHERE generated_at > datetime('now','-24 hours')").fetchone()[0]
        crit_preds  = c.execute("SELECT COUNT(*) FROM predictions WHERE generated_at > datetime('now','-24 hours') AND prediction_type='CRITICAL'").fetchone()[0]
        new_victims = c.execute("SELECT COUNT(*) FROM dw_ransomware_victims WHERE created_at > datetime('now','-24 hours')").fetchone()[0]
        new_cves    = c.execute("SELECT COUNT(*) FROM vulnerabilities WHERE published > date('now','-1 day')").fetchone()[0]
        conf_preds  = c.execute("SELECT COUNT(*) FROM predictions WHERE confirmed_at > datetime('now','-24 hours')").fetchone()[0]
        total_iocs  = c.execute("SELECT COUNT(*) FROM iocs").fetchone()[0]

        # Top malware families
        top_malware = c.execute("""SELECT malware_family, COUNT(*) as cnt FROM iocs
            WHERE created_at > datetime('now','-24 hours') AND malware_family != ''
            GROUP BY malware_family ORDER BY cnt DESC LIMIT 5""").fetchall()

        # Top threat actors
        top_actors = c.execute("""SELECT threat_actor, COUNT(*) as cnt FROM iocs
            WHERE created_at > datetime('now','-24 hours') AND threat_actor != '' AND threat_actor IS NOT NULL
            GROUP BY threat_actor ORDER BY cnt DESC LIMIT 3""").fetchall()

        conn.close()

        malware_str = "\n".join(f"  • {r[0]}: {r[1]} IOCs" for r in top_malware) or "  None"
        actors_str  = "\n".join(f"  • {r[0]}: {r[1]} IOCs" for r in top_actors) or "  None"

        text = f"""📊 <b>V Hunt Daily Digest</b>
{datetime.now(timezone.utc).strftime('%A, %d %B %Y')}

<b>📈 Last 24 Hours:</b>
  🔴 New IOCs: <b>{new_iocs:,}</b> (Total: {total_iocs:,})
  🎯 New Predictions: <b>{new_preds}</b> ({crit_preds} CRITICAL)
  ✅ Confirmed Predictions: <b>{conf_preds}</b>
  ☠️ New Ransomware Victims: <b>{new_victims}</b>
  🔓 New CVEs: <b>{new_cves}</b>

<b>🦠 Top Malware Families:</b>
{malware_str}

<b>👤 Top Threat Actors:</b>
{actors_str}

🔗 <a href="http://localhost:5000">Open V Hunt Dashboard</a>"""
        return send_message(text)
    except Exception as e:
        print(f"[TG] Digest error: {e}")
        return False

# ── Alert watcher ─────────────────────────────────────────────────────────────
_last_ioc_check    = 0
_last_pred_check   = 0
_last_victim_check = 0
_alerted_iocs      = set()
_alerted_preds     = set()
_alerted_victims   = set()
_last_digest_day   = -1

def _watch_loop():
    """Background loop — checks for new alerts every 2 minutes."""
    global _last_ioc_check, _last_pred_check, _last_victim_check
    global _alerted_iocs, _alerted_preds, _alerted_victims, _last_digest_day

    _, _, enabled = _get_config()
    if not enabled:
        print("[TG] Alerts disabled — set TELEGRAM_ALERTS_ENABLED=true in .env")
        return

    print("[TG] Alert watcher started")
    time.sleep(30)  # Wait for startup

    while True:
        try:
            conn = get_db()
            c    = conn.cursor()
            now  = datetime.now(timezone.utc)

            # ── Critical IOC alerts ───────────────────────────────────────────
            c.execute("""SELECT id, value, type, malware_family, confidence,
                                threat_actor, source, severity
                         FROM iocs
                         WHERE confidence >= 80
                         AND created_at > datetime('now','-5 minutes')
                         AND (severity='CRITICAL' OR severity='HIGH')
                         ORDER BY confidence DESC LIMIT 5""")
            for row in c.fetchall():
                ioc_id = row[0]
                if ioc_id not in _alerted_iocs:
                    alert_critical_ioc(dict(row))
                    _alerted_iocs.add(ioc_id)
                    if len(_alerted_iocs) > 1000:
                        _alerted_iocs = set(list(_alerted_iocs)[-500:])

            # ── New CRITICAL/HIGH prediction alerts ───────────────────────────
            c.execute("""SELECT id, title, prediction_type, confidence, risk_score,
                                target_sectors, target_regions, velocity_signal,
                                darkweb_signal, reasoning
                         FROM predictions
                         WHERE generated_at > datetime('now','-6 minutes')
                         AND prediction_type IN ('CRITICAL','HIGH')
                         ORDER BY risk_score DESC LIMIT 3""")
            for row in c.fetchall():
                pred_id = row[0]
                if pred_id not in _alerted_preds:
                    alert_new_prediction(dict(zip(
                        ['id','title','prediction_type','confidence','risk_score',
                         'target_sectors','target_regions','velocity_signal',
                         'darkweb_signal','reasoning'], row)))
                    _alerted_preds.add(pred_id)
                    if len(_alerted_preds) > 500:
                        _alerted_preds = set(list(_alerted_preds)[-250:])

            # ── New ransomware victim alerts ──────────────────────────────────
            c.execute("""SELECT id, group_name, victim_name, victim_sector,
                                victim_country, published_at, description
                         FROM dw_ransomware_victims
                         WHERE created_at > datetime('now','-16 minutes')
                         ORDER BY created_at DESC LIMIT 5""")
            for row in c.fetchall():
                vic_id = row[0]
                if vic_id not in _alerted_victims:
                    alert_ransomware_victim(dict(zip(
                        ['id','group_name','victim_name','victim_sector',
                         'victim_country','published_at','description'], row)))
                    _alerted_victims.add(vic_id)
                    if len(_alerted_victims) > 1000:
                        _alerted_victims = set(list(_alerted_victims)[-500:])

            conn.close()

            # ── Daily digest at 08:00 UTC ─────────────────────────────────────
            if now.hour == 8 and now.day != _last_digest_day:
                send_daily_digest()
                _last_digest_day = now.day

        except Exception as e:
            print(f"[TG] Watcher error: {e}")

        time.sleep(120)  # Check every 2 minutes

def start_alert_watcher():
    """Start the background alert watcher."""
    t = threading.Thread(target=_watch_loop, daemon=True, name="VHuntTelegramAlerts")
    t.start()
    print("[TG] Telegram alert system initialized")

def test_connection() -> Dict:
    """Test Telegram bot connection."""
    token, chat_id, enabled = _get_config()
    if not token:
        return {"ok": False, "error": "TELEGRAM_BOT_TOKEN not set in .env"}
    if not chat_id:
        return {"ok": False, "error": "TELEGRAM_CHAT_ID not set in .env"}
    try:
        r = requests.get(f"https://api.telegram.org/bot{token}/getMe", timeout=10)
        if r.status_code == 200:
            bot = r.json().get("result", {})
            # Send test message
            sent = send_message(
                f"🤖 <b>V Hunt Connected!</b>\n\nBot: @{bot.get('username','')}\nTime: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}\n\nAlerts are now active."
            )
            return {
                "ok":      True,
                "bot":     bot.get("username",""),
                "chat_id": chat_id,
                "enabled": enabled,
                "test_sent": sent,
            }
        return {"ok": False, "error": f"Telegram API returned {r.status_code}"}
    except Exception as e:
        return {"ok": False, "error": str(e)}

def get_alert_config() -> Dict:
    """Get current alert configuration."""
    token, chat_id, enabled = _get_config()
    return {
        "enabled":        enabled,
        "bot_configured": bool(token),
        "chat_configured":bool(chat_id),
        "token_preview":  f"{token[:10]}..." if token else "",
        "chat_id":        chat_id,
        "alert_types": {
            "critical_iocs":       True,
            "high_predictions":    True,
            "ransomware_victims":  True,
            "kill_chain_events":   True,
            "va_critical":         True,
            "daily_digest":        True,
        }
    }
