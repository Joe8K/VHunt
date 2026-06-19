"""
V Hunt — Telegram Channel Monitor for Dark Web Intelligence
Uses Telethon to monitor threat intel channels and CTI feeds.
"""
import os, re, json, asyncio, sqlite3
from datetime import datetime
from typing import Optional

DB_PATH = "/opt/vhunt/data/vhunt.db"

# Known threat intel Telegram channels (public)
DEFAULT_CHANNELS = [
    "vxunderground",
    "darkfeed_news",
    "ransomwaremap",
]

# IOC extraction patterns
IOC_PATTERNS = {
    "ipv4":   r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b",
    "domain": r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+(?:com|net|org|io|ru|cn|onion|tk)\b",
    "md5":    r"\b[a-fA-F0-9]{32}\b",
    "sha256": r"\b[a-fA-F0-9]{64}\b",
    "cve":    r"CVE-\d{4}-\d{4,7}",
    "btc":    r"\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b",
    "email":  r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b",
}

# Keywords that flag a message as high priority
HIGH_PRIORITY_KEYWORDS = [
    "0day", "zero-day", "rce", "ransomware", "data breach", "leaked",
    "exploit", "critical", "emergency", "apt", "nation state", "c2", "c&c",
    "stealer", "infostealer", "darkweb", "dark web", "onion"
]

def init_telegram_schema():
    db = sqlite3.connect(DB_PATH)
    db.execute("""
        CREATE TABLE IF NOT EXISTS tg_messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            channel TEXT,
            message_id INTEGER,
            sender TEXT,
            text TEXT,
            date TEXT,
            has_ioc INTEGER DEFAULT 0,
            iocs TEXT DEFAULT "{}",
            priority TEXT DEFAULT "normal",
            processed INTEGER DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    db.execute("""
        CREATE TABLE IF NOT EXISTS tg_channels (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE,
            title TEXT,
            active INTEGER DEFAULT 1,
            last_checked TIMESTAMP,
            message_count INTEGER DEFAULT 0,
            added_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    db.execute("""
        CREATE TABLE IF NOT EXISTS tg_iocs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            message_id INTEGER,
            channel TEXT,
            ioc_type TEXT,
            ioc_value TEXT,
            context TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    db.commit()
    db.close()

def extract_iocs(text: str) -> dict:
    """Extract IOCs from message text."""
    found = {}
    for ioc_type, pattern in IOC_PATTERNS.items():
        matches = list(set(re.findall(pattern, text)))
        if matches:
            found[ioc_type] = matches[:10]  # cap per type
    return found

def score_priority(text: str, iocs: dict) -> str:
    """Score message priority based on keywords and IOC count."""
    text_lower = text.lower()
    kw_hits = sum(1 for kw in HIGH_PRIORITY_KEYWORDS if kw in text_lower)
    ioc_count = sum(len(v) for v in iocs.values())
    if kw_hits >= 3 or ioc_count >= 5 or "cve" in iocs:
        return "critical"
    elif kw_hits >= 1 or ioc_count >= 2:
        return "high"
    return "normal"

def get_channels() -> list:
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    rows = db.execute("SELECT * FROM tg_channels WHERE active=1").fetchall()
    db.close()
    return [dict(r) for r in rows]

def add_channel(username: str, title: str = "") -> bool:
    username = username.lstrip("@")
    db = sqlite3.connect(DB_PATH)
    try:
        db.execute(
            "INSERT OR IGNORE INTO tg_channels (username, title) VALUES (?,?)",
            (username, title or username)
        )
        db.commit()
        return True
    except Exception:
        return False
    finally:
        db.close()

def remove_channel(username: str):
    db = sqlite3.connect(DB_PATH)
    db.execute("UPDATE tg_channels SET active=0 WHERE username=?", (username,))
    db.commit()
    db.close()

def get_recent_messages(limit: int = 50, priority: str = None) -> list:
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    if priority:
        rows = db.execute(
            "SELECT * FROM tg_messages WHERE priority=? ORDER BY created_at DESC LIMIT ?",
            (priority, limit)
        ).fetchall()
    else:
        rows = db.execute(
            "SELECT * FROM tg_messages ORDER BY created_at DESC LIMIT ?",
            (limit,)
        ).fetchall()
    db.close()
    return [dict(r) for r in rows]

def get_tg_stats() -> dict:
    db = sqlite3.connect(DB_PATH)
    total   = db.execute("SELECT COUNT(*) FROM tg_messages").fetchone()[0]
    high    = db.execute("SELECT COUNT(*) FROM tg_messages WHERE priority IN ('critical','high')").fetchone()[0]
    ioc_msg = db.execute("SELECT COUNT(*) FROM tg_messages WHERE has_ioc=1").fetchone()[0]
    channels= db.execute("SELECT COUNT(*) FROM tg_channels WHERE active=1").fetchone()[0]
    iocs    = db.execute("SELECT COUNT(*) FROM tg_iocs").fetchone()[0]
    db.close()
    return {
        "total_messages": total,
        "high_priority":  high,
        "ioc_messages":   ioc_msg,
        "active_channels":channels,
        "total_iocs":     iocs,
    }

async def monitor_channels_async(channels: list = None, limit_per_channel: int = 20) -> dict:
    """
    Async Telethon monitor. Fetches recent messages from channels.
    Requires TELEGRAM_API_ID and TELEGRAM_API_HASH in env.
    """
    api_id   = os.getenv("TELEGRAM_API_ID")
    api_hash = os.getenv("TELEGRAM_API_HASH")
    bot_token= os.getenv("TELEGRAM_BOT_TOKEN")

    if not api_id or not api_hash:
        return {
            "error": "TELEGRAM_API_ID and TELEGRAM_API_HASH not set in .env",
            "setup": "Get credentials at https://my.telegram.org/apps"
        }

    try:
        from telethon import TelegramClient
        from telethon.errors import ChannelPrivateError, UsernameNotOccupiedError
    except ImportError:
        return {"error": "telethon not installed. Run: pip install telethon --break-system-packages"}

    targets = channels or [c["username"] for c in get_channels()] or DEFAULT_CHANNELS
    if not targets:
        return {"error": "No channels configured. Add channels first."}

    results = {"processed": 0, "iocs_found": 0, "high_priority": 0, "channels": {}}
    db = sqlite3.connect(DB_PATH)

    session_file = "/opt/vhunt/data/tg_session"

    async with TelegramClient(session_file, int(api_id), api_hash) as client:
        if bot_token and not await client.is_user_authorized():
            await client.sign_in(bot_token=bot_token)

        for channel in targets:
            channel = channel.lstrip("@")
            ch_result = {"messages": 0, "iocs": 0, "errors": []}

            try:
                entity = await client.get_entity(channel)
                messages = await client.get_messages(entity, limit=limit_per_channel)

                for msg in messages:
                    if not msg.text:
                        continue

                    iocs = extract_iocs(msg.text)
                    has_ioc = 1 if iocs else 0
                    priority = score_priority(msg.text, iocs)

                    # Check if already stored
                    existing = db.execute(
                        "SELECT id FROM tg_messages WHERE channel=? AND message_id=?",
                        (channel, msg.id)
                    ).fetchone()

                    if not existing:
                        db.execute("""
                            INSERT INTO tg_messages
                            (channel, message_id, sender, text, date, has_ioc, iocs, priority)
                            VALUES (?,?,?,?,?,?,?,?)
                        """, (
                            channel, msg.id,
                            str(msg.sender_id or ""),
                            msg.text[:2000],
                            str(msg.date),
                            has_ioc,
                            json.dumps(iocs),
                            priority
                        ))

                        # Store individual IOCs
                        for ioc_type, values in iocs.items():
                            for val in values:
                                db.execute("""
                                    INSERT INTO tg_iocs (message_id, channel, ioc_type, ioc_value, context)
                                    VALUES (?,?,?,?,?)
                                """, (msg.id, channel, ioc_type, val, msg.text[:200]))

                        results["processed"] += 1
                        ch_result["messages"] += 1
                        if iocs:
                            results["iocs_found"] += sum(len(v) for v in iocs.values())
                            ch_result["iocs"] += 1
                        if priority in ("critical", "high"):
                            results["high_priority"] += 1

                # Update channel record
                db.execute("""
                    INSERT OR IGNORE INTO tg_channels (username, title) VALUES (?,?)
                """, (channel, getattr(entity, "title", channel)))
                db.execute("""
                    UPDATE tg_channels SET last_checked=CURRENT_TIMESTAMP,
                    message_count=message_count+? WHERE username=?
                """, (ch_result["messages"], channel))

            except ChannelPrivateError:
                ch_result["errors"].append("Private channel — cannot access")
            except UsernameNotOccupiedError:
                ch_result["errors"].append("Channel not found")
            except Exception as e:
                ch_result["errors"].append(str(e))

            results["channels"][channel] = ch_result

    db.commit()
    db.close()
    return results

def monitor_channels(channels: list = None, limit: int = 20) -> dict:
    """Sync wrapper for async monitor."""
    try:
        loop = asyncio.get_event_loop()
        if loop.is_running():
            import concurrent.futures
            with concurrent.futures.ThreadPoolExecutor() as pool:
                future = pool.submit(
                    asyncio.run,
                    monitor_channels_async(channels, limit)
                )
                return future.result(timeout=120)
        else:
            return loop.run_until_complete(monitor_channels_async(channels, limit))
    except Exception as e:
        return {"error": str(e)}
