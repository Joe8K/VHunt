"""
socint_collector.py — V Hunt SOCINT Platform
File 1 of 5: Platform Collectors + IOC Extraction + Keyword Watchlist
Covers: Phase 1 (all platform connectors) + Phase 2 (IOC extraction, metadata, network mapping)

Platforms:
  Live:      Reddit, Telegram, Mastodon, Bluesky, RSS/Blogs, Paste sites, YouTube
  Keyed:     X/Twitter (tweepy), Discord (discord.py)
  Passive:   LinkedIn, Facebook scrape hints (public pages only, no auth)

Author: V Hunt Platform
"""

import os
import re
import json
import time
import hashlib
import logging
import asyncio
import sqlite3
import requests
import feedparser
from datetime import datetime, timezone, timedelta
from typing import Optional
from urllib.parse import urlparse, quote_plus
from collections import defaultdict

logger = logging.getLogger("socint_collector")

# ─────────────────────────────────────────────
# DB PATH — matches V Hunt core config
# ─────────────────────────────────────────────
# Load .env into os.environ so os.environ.get() calls work
def _load_dotenv():
    try:
        with open('/opt/vhunt/.env') as _f:
            for _line in _f:
                _line = _line.strip()
                if '=' in _line and not _line.startswith('#'):
                    _k, _, _v = _line.partition('=')
                    _k = _k.strip()
                    _v = _v.strip().strip('"').strip("'")
                    if _k and _k not in os.environ:
                        os.environ[_k] = _v
    except Exception:
        pass
_load_dotenv()

DB_PATH = os.environ.get("VHUNT_DB", "/opt/vhunt/data/vhunt.db")

def get_db():
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=30000")
    conn.row_factory = sqlite3.Row
    return conn

# ─────────────────────────────────────────────
# DB SCHEMA — 6 new tables
# ─────────────────────────────────────────────
SCHEMA = """
CREATE TABLE IF NOT EXISTS social_posts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    platform TEXT NOT NULL,
    post_id TEXT,
    author TEXT,
    content TEXT,
    url TEXT,
    score REAL DEFAULT 0,
    relevance REAL DEFAULT 0,
    sentiment TEXT DEFAULT 'neutral',
    geo_lat REAL,
    geo_lon REAL,
    geo_location TEXT,
    timestamp TEXT,
    fetched_at TEXT DEFAULT (datetime('now')),
    ioc_count INTEGER DEFAULT 0,
    keyword_hits TEXT,
    raw_json TEXT,
    UNIQUE(platform, post_id)
);

CREATE TABLE IF NOT EXISTS social_keywords (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    keyword TEXT NOT NULL UNIQUE,
    category TEXT DEFAULT 'general',
    active INTEGER DEFAULT 1,
    hit_count INTEGER DEFAULT 0,
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS social_iocs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    post_id INTEGER,
    platform TEXT,
    ioc_type TEXT,
    ioc_value TEXT,
    confidence REAL DEFAULT 0.5,
    context TEXT,
    extracted_at TEXT DEFAULT (datetime('now')),
    imported_to_iocs INTEGER DEFAULT 0,
    FOREIGN KEY(post_id) REFERENCES social_posts(id)
);

CREATE TABLE IF NOT EXISTS social_identities (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    handle TEXT,
    platform TEXT,
    display_name TEXT,
    bio TEXT,
    linked_handles TEXT,
    linked_emails TEXT,
    linked_domains TEXT,
    linked_wallets TEXT,
    activity_pattern TEXT,
    risk_score REAL DEFAULT 0,
    first_seen TEXT,
    last_seen TEXT,
    post_count INTEGER DEFAULT 0,
    notes TEXT,
    UNIQUE(platform, handle)
);

CREATE TABLE IF NOT EXISTS social_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_type TEXT,
    platform TEXT,
    keyword TEXT,
    post_id INTEGER,
    summary TEXT,
    severity TEXT DEFAULT 'medium',
    acknowledged INTEGER DEFAULT 0,
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS social_network_map (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_handle TEXT,
    target_handle TEXT,
    platform TEXT,
    relation_type TEXT,
    weight REAL DEFAULT 1.0,
    first_seen TEXT,
    last_seen TEXT,
    UNIQUE(source_handle, target_handle, platform)
);
"""

def init_db():
    conn = get_db()
    try:
        for stmt in SCHEMA.strip().split(";"):
            s = stmt.strip()
            if s:
                conn.execute(s)
        conn.commit()
        _seed_default_keywords(conn)
    finally:
        conn.close()

def _seed_default_keywords(conn):
    """
    Seed default CTI keyword categories.
    Analyst sets their org domain via the UI settings page.
    Org-specific keywords are loaded from social_keywords table at runtime.
    """
    defaults = [
        # Threat activity
        ("ransomware", "threat"), ("data breach", "threat"), ("initial access", "threat"),
        ("0day", "threat"), ("zero-day", "threat"), ("exploit", "threat"),
        ("credentials leaked", "threat"), ("combo list", "threat"),
        ("stealer log", "threat"), ("malware sample", "threat"),
        ("C2 server", "threat"), ("command and control", "threat"),
        ("lateral movement", "threat"), ("privilege escalation", "threat"),
        # IOC sharing
        ("IOC", "ioc"), ("indicator of compromise", "ioc"), ("hash", "ioc"),
        ("SHA256", "ioc"), ("YARA rule", "ioc"), ("Suricata", "ioc"),
        # CVE / vuln
        ("CVE-", "cve"), ("critical vulnerability", "cve"), ("CVSS 10", "cve"),
        ("proof of concept", "cve"), ("PoC", "cve"), ("patch bypass", "cve"),
        # Threat actors
        ("APT", "actor"), ("threat actor", "actor"), ("nation state", "actor"),
        ("hacktivist", "actor"), ("ransomware group", "actor"),
        # Dark / underground
        ("dark web", "darkweb"), ("onion", "darkweb"), ("telegram leak", "darkweb"),
        ("dump", "darkweb"), ("access sale", "darkweb"), ("initial access broker", "darkweb"),
        # Disinformation
        ("deepfake", "disinfo"), ("synthetic media", "disinfo"),
        ("coordinated inauthentic", "disinfo"), ("bot network", "disinfo"),
    ]
    for kw, cat in defaults:
        try:
            conn.execute(
                "INSERT OR IGNORE INTO social_keywords (keyword, category) VALUES (?, ?)",
                (kw, cat)
            )
        except Exception:
            pass
    conn.commit()

# ─────────────────────────────────────────────
# IOC EXTRACTOR
# ─────────────────────────────────────────────
IP_RE        = re.compile(r'\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b')
DOMAIN_RE    = re.compile(r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+(?:com|net|org|io|xyz|ru|cn|onion|gov|edu|mil|info|biz|co|uk|de|fr|jp|br|in|au)\b', re.I)
MD5_RE       = re.compile(r'\b[a-fA-F0-9]{32}\b')
SHA1_RE      = re.compile(r'\b[a-fA-F0-9]{40}\b')
SHA256_RE    = re.compile(r'\b[a-fA-F0-9]{64}\b')
CVE_RE       = re.compile(r'\bCVE-\d{4}-\d{4,7}\b', re.I)
EMAIL_RE     = re.compile(r'\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b')
URL_RE       = re.compile(r'https?://[^\s\'"<>]{4,}', re.I)
WALLET_BTC   = re.compile(r'\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b')
WALLET_ETH   = re.compile(r'\b0x[a-fA-F0-9]{40}\b')
MITRE_RE     = re.compile(r'\bT\d{4}(?:\.\d{3})?\b')
REGISTRY_RE  = re.compile(r'\bHK(?:EY_LOCAL_MACHINE|LM|CU|CR|U|CC|PD)\\[^\s]{4,}', re.I)

# Private/reserved IPs to exclude
_PRIVATE = re.compile(
    r'^(?:10\.|127\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.|192\.168\.|0\.0\.0\.0|255\.255\.255\.255)'
)

def extract_iocs(text: str) -> list[dict]:
    results = []
    seen = set()

    def add(ioc_type, value, confidence=0.7):
        key = f"{ioc_type}:{value}"
        if key not in seen:
            seen.add(key)
            results.append({"type": ioc_type, "value": value, "confidence": confidence})

    for ip in IP_RE.findall(text):
        if not _PRIVATE.match(ip):
            add("ip", ip, 0.85)

    for domain in DOMAIN_RE.findall(text):
        if len(domain) > 4 and "." in domain:
            add("domain", domain.lower(), 0.75)

    for h in SHA256_RE.findall(text):
        add("sha256", h.lower(), 0.95)

    for h in SHA1_RE.findall(text):
        add("sha1", h.lower(), 0.9)

    for h in MD5_RE.findall(text):
        add("md5", h.lower(), 0.85)

    for cve in CVE_RE.findall(text):
        add("cve", cve.upper(), 0.98)

    for email in EMAIL_RE.findall(text):
        add("email", email.lower(), 0.8)

    for url in URL_RE.findall(text):
        add("url", url, 0.75)

    for wallet in WALLET_BTC.findall(text):
        add("wallet_btc", wallet, 0.7)

    for wallet in WALLET_ETH.findall(text):
        add("wallet_eth", wallet, 0.9)

    for tech in MITRE_RE.findall(text):
        add("mitre_technique", tech.upper(), 0.95)

    for reg in REGISTRY_RE.findall(text):
        add("registry_key", reg, 0.8)

    return results

# ─────────────────────────────────────────────
# KEYWORD MATCHER
# ─────────────────────────────────────────────
def get_active_keywords(conn) -> list[dict]:
    rows = conn.execute(
        "SELECT keyword, category FROM social_keywords WHERE active=1"
    ).fetchall()
    return [dict(r) for r in rows]

def match_keywords(text: str, keywords: list[dict]) -> list[str]:
    text_lower = text.lower()
    hits = []
    for kw in keywords:
        if kw["keyword"].lower() in text_lower:
            hits.append(kw["keyword"])
    return hits

def relevance_score(text: str, keywords: list[dict], iocs: list[dict]) -> float:
    hits = match_keywords(text, keywords)
    score = 0.0
    score += min(len(hits) * 0.15, 0.6)
    score += min(len(iocs) * 0.1, 0.4)
    # Boost for high-value IOC types
    for ioc in iocs:
        if ioc["type"] in ("sha256", "cve", "ip"):
            score += 0.05
    return min(round(score, 3), 1.0)

# ─────────────────────────────────────────────
# GEOLOCATION EXTRACTOR
# ─────────────────────────────────────────────
GEO_PATTERNS = [
    re.compile(r'\b(?:in|from|at|near|location[:\s]+)([A-Z][a-z]+(?:[,\s]+[A-Z][a-z]+)*)', re.I),
    re.compile(r'#([A-Z][a-z]+(?:[A-Z][a-z]+)*)'),
]

COUNTRY_COORDS = {
    "usa": (37.09, -95.71), "united states": (37.09, -95.71),
    "russia": (61.52, 105.31), "china": (35.86, 104.19),
    "ukraine": (48.37, 31.16), "iran": (32.42, 53.68),
    "north korea": (40.33, 127.51), "india": (20.59, 78.96),
    "germany": (51.16, 10.45), "uk": (55.37, -3.43),
    "united kingdom": (55.37, -3.43), "france": (46.22, 2.21),
    "brazil": (-14.23, -51.92), "australia": (-25.27, 133.77),
}

def extract_geo(text: str) -> dict:
    text_lower = text.lower()
    for name, coords in COUNTRY_COORDS.items():
        if name in text_lower:
            return {"location": name.title(), "lat": coords[0], "lon": coords[1]}
    return {}

# ─────────────────────────────────────────────
# SENTIMENT ANALYSIS (lightweight, no model needed)
# ─────────────────────────────────────────────
_POS_WORDS = {"fixed", "patched", "resolved", "mitigated", "safe", "secure", "update", "protect"}
_NEG_WORDS = {"breach", "leak", "attack", "exploit", "malware", "ransomware", "compromised",
              "stolen", "hacked", "vulnerability", "zero-day", "critical", "exposed", "dumped"}
_THREAT_WORDS = {"pwned", "owned", "rooted", "shell", "access", "admin", "root", "bypass",
                 "escalate", "inject", "reverse", "payload", "beacon", "implant"}

def simple_sentiment(text: str) -> str:
    words = set(text.lower().split())
    neg = len(words & _NEG_WORDS)
    threat = len(words & _THREAT_WORDS)
    pos = len(words & _POS_WORDS)
    if threat >= 2 or neg >= 3:
        return "threatening"
    if neg >= 1:
        return "negative"
    if pos >= 2:
        return "positive"
    return "neutral"

# ─────────────────────────────────────────────
# SAVE POST TO DB
# ─────────────────────────────────────────────
def save_post(conn, platform: str, post_id: str, author: str, content: str,
              url: str = "", score: float = 0, timestamp: str = "",
              raw_json: dict = None) -> Optional[int]:
    keywords = get_active_keywords(conn)
    iocs = extract_iocs(content)
    keyword_hits = match_keywords(content, keywords)
    relevance = relevance_score(content, keywords, iocs)
    sentiment = simple_sentiment(content)
    geo = extract_geo(content)

    if not timestamp:
        timestamp = datetime.now(timezone.utc).isoformat()

    try:
        cur = conn.execute("""
            INSERT OR IGNORE INTO social_posts
            (platform, post_id, author, content, url, score, relevance,
             sentiment, geo_lat, geo_lon, geo_location, timestamp,
             ioc_count, keyword_hits, raw_json)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """, (
            platform, str(post_id), author, content, url,
            score, relevance, sentiment,
            geo.get("lat"), geo.get("lon"), geo.get("location"),
            timestamp, len(iocs),
            json.dumps(keyword_hits),
            json.dumps(raw_json or {})
        ))
        conn.commit()
        row_id = cur.lastrowid

        # Save extracted IOCs
        for ioc in iocs:
            conn.execute("""
                INSERT INTO social_iocs (post_id, platform, ioc_type, ioc_value, confidence, context)
                VALUES (?,?,?,?,?,?)
            """, (row_id, platform, ioc["type"], ioc["value"], ioc["confidence"],
                  content[:200]))
        conn.commit()

        # Auto-import high-confidence IOCs to main iocs table (score >= 0.85)
        for ioc in iocs:
            if ioc["confidence"] >= 0.85 and ioc["type"] in ("ip", "domain", "sha256", "sha1", "md5", "cve", "url"):
                try:
                    conn.execute("""
                        INSERT OR IGNORE INTO iocs
                        (type, value, source, severity, confidence, first_seen, last_seen, tags)
                        VALUES (?,?,?,?,?,?,?,?)
                    """, (
                        ioc["type"], ioc["value"], f"socint:{platform}",
                        "medium", ioc["confidence"],
                        timestamp, timestamp,
                        f"socint,{platform}"
                    ))
                except Exception:
                    pass
        conn.commit()

        # Update identity tracker
        if author:
            _update_identity(conn, platform, author, content, timestamp)

        # Keyword hit alerts
        if keyword_hits and relevance >= 0.3:
            for kw in keyword_hits[:3]:
                conn.execute("""
                    INSERT INTO social_alerts
                    (alert_type, platform, keyword, post_id, summary, severity)
                    VALUES (?,?,?,?,?,?)
                """, (
                    "keyword_hit", platform, kw, row_id,
                    f"Keyword '{kw}' found in {platform} post by {author}: {content[:120]}",
                    "high" if relevance >= 0.7 else "medium"
                ))
            conn.commit()

            # Increment keyword hit counter
            for kw in keyword_hits:
                conn.execute(
                    "UPDATE social_keywords SET hit_count=hit_count+1 WHERE keyword=?", (kw,)
                )
            conn.commit()

        return row_id
    except Exception as e:
        logger.error(f"save_post error [{platform}]: {e}")
        return None

def _update_identity(conn, platform: str, handle: str, content: str, timestamp: str):
    existing = conn.execute(
        "SELECT id, post_count, linked_handles FROM social_identities WHERE platform=? AND handle=?",
        (platform, handle)
    ).fetchone()

    if existing:
        conn.execute("""
            UPDATE social_identities
            SET post_count=post_count+1, last_seen=?
            WHERE platform=? AND handle=?
        """, (timestamp, platform, handle))
    else:
        conn.execute("""
            INSERT OR IGNORE INTO social_identities
            (handle, platform, first_seen, last_seen, post_count)
            VALUES (?,?,?,?,1)
        """, (handle, platform, timestamp, timestamp))
    conn.commit()

# ─────────────────────────────────────────────
# ① REDDIT COLLECTOR
# ─────────────────────────────────────────────
REDDIT_SUBS = [
    "netsec", "malware", "cybersecurity", "darknet", "hacking",
    "netsecstudents", "AskNetsec", "ReverseEngineering", "blackhat",
    "Intelligence", "osint", "threatintelligence"
]

def collect_reddit(conn, limit: int = 25) -> dict:
    client_id     = os.environ.get("REDDIT_CLIENT_ID", "")
    client_secret = os.environ.get("REDDIT_CLIENT_SECRET", "")
    user_agent    = os.environ.get("REDDIT_USER_AGENT", "VHuntSOCINT/1.0")

    stats = {"platform": "reddit", "fetched": 0, "saved": 0, "iocs": 0, "errors": []}

    if not client_id or not client_secret:
        stats["errors"].append("REDDIT_CLIENT_ID / REDDIT_CLIENT_SECRET not configured")
        return stats

    try:
        import praw
        reddit = praw.Reddit(
            client_id=client_id,
            client_secret=client_secret,
            user_agent=user_agent
        )

        # Get org keywords from DB for targeted subreddit search
        org_kws = [r["keyword"] for r in conn.execute(
            "SELECT keyword FROM social_keywords WHERE category='org' AND active=1"
        ).fetchall()]

        for sub_name in REDDIT_SUBS:
            try:
                sub = reddit.subreddit(sub_name)
                posts = list(sub.new(limit=limit))

                for post in posts:
                    stats["fetched"] += 1
                    content = f"{post.title}\n{post.selftext or ''}"
                    ts = datetime.fromtimestamp(post.created_utc, tz=timezone.utc).isoformat()

                    row_id = save_post(
                        conn=conn,
                        platform="reddit",
                        post_id=post.id,
                        author=str(post.author) if post.author else "[deleted]",
                        content=content,
                        url=f"https://reddit.com{post.permalink}",
                        score=float(post.score),
                        timestamp=ts,
                        raw_json={
                            "subreddit": sub_name,
                            "upvote_ratio": post.upvote_ratio,
                            "num_comments": post.num_comments,
                            "flair": post.link_flair_text,
                        }
                    )
                    if row_id:
                        stats["saved"] += 1
                        stats["iocs"] += len(extract_iocs(content))

                # Search for org keywords specifically
                for kw in org_kws[:3]:
                    try:
                        for result in sub.search(kw, limit=5, time_filter="week"):
                            content = f"{result.title}\n{result.selftext or ''}"
                            ts = datetime.fromtimestamp(result.created_utc, tz=timezone.utc).isoformat()
                            save_post(conn, "reddit", f"search_{result.id}", str(result.author),
                                      content, f"https://reddit.com{result.permalink}",
                                      float(result.score), ts)
                    except Exception:
                        pass

            except Exception as e:
                stats["errors"].append(f"r/{sub_name}: {str(e)[:80]}")

    except ImportError:
        stats["errors"].append("praw not installed — run: pip install praw --break-system-packages")
    except Exception as e:
        stats["errors"].append(str(e)[:120])

    return stats

# ─────────────────────────────────────────────
# ② TELEGRAM COLLECTOR
# ─────────────────────────────────────────────
TELEGRAM_CHANNELS = [
    # Public threat intel channels — analysts add their own via UI
    "vxunderground", "thecyberexpress", "breachdetector",
    "cybersecuritynews", "ransomwarenews", "darkfeed_io",
    "socradar_official", "recordedfuture_news",
]

def collect_telegram(conn, limit: int = 30) -> dict:
    api_id   = os.environ.get("TELEGRAM_API_ID", "")
    api_hash = os.environ.get("TELEGRAM_API_HASH", "")

    stats = {"platform": "telegram", "fetched": 0, "saved": 0, "iocs": 0, "errors": []}

    if not api_id or not api_hash:
        stats["errors"].append("TELEGRAM_API_ID / TELEGRAM_API_HASH not configured")
        return stats

    try:
        from telethon.sync import TelegramClient
        from telethon.tl.types import MessageMediaPhoto, MessageMediaDocument

        session_path = "/opt/vhunt/data/tg_session"
        client = TelegramClient(session_path, int(api_id), api_hash)

        # Get custom channels from DB
        custom_channels = [r["keyword"] for r in conn.execute(
            "SELECT keyword FROM social_keywords WHERE category='telegram_channel' AND active=1"
        ).fetchall()]
        channels = list(set(TELEGRAM_CHANNELS + custom_channels))

        with client:
            for channel in channels:
                try:
                    entity = client.get_entity(channel)
                    messages = client.get_messages(entity, limit=limit)
                    for msg in messages:
                        if not msg.text:
                            continue
                        stats["fetched"] += 1
                        ts = msg.date.astimezone(timezone.utc).isoformat()
                        author = str(msg.sender_id) if msg.sender_id else channel
                        has_media = msg.media is not None
                        media_type = ""
                        if isinstance(msg.media, MessageMediaPhoto):
                            media_type = "photo"
                        elif isinstance(msg.media, MessageMediaDocument):
                            media_type = "document"

                        row_id = save_post(
                            conn=conn,
                            platform="telegram",
                            post_id=str(msg.id),
                            author=author,
                            content=msg.text,
                            url=f"https://t.me/{channel}/{msg.id}",
                            score=float(msg.forwards or 0),
                            timestamp=ts,
                            raw_json={
                                "channel": channel,
                                "views": msg.views,
                                "forwards": msg.forwards,
                                "replies": msg.replies.replies if msg.replies else 0,
                                "has_media": has_media,
                                "media_type": media_type,
                            }
                        )
                        if row_id:
                            stats["saved"] += 1
                            stats["iocs"] += len(extract_iocs(msg.text))

                except Exception as e:
                    stats["errors"].append(f"telegram/{channel}: {str(e)[:80]}")

    except ImportError:
        stats["errors"].append("telethon not installed — run: pip install telethon --break-system-packages")
    except Exception as e:
        stats["errors"].append(str(e)[:120])

    return stats

# ─────────────────────────────────────────────
# ③ MASTODON COLLECTOR
# ─────────────────────────────────────────────
MASTODON_INSTANCES = ["infosec.exchange", "fosstodon.org", "fosstodon.org"]
MASTODON_TAGS = ["threatintel", "cybersecurity", "malware", "infosec", "ioc", "cve", "ransomware"]

def collect_mastodon(conn, limit: int = 40) -> dict:
    """Collect from Mastodon public timeline — no auth needed."""
    import requests as _mreq, re as _re

    stats = {"platform": "mastodon", "fetched": 0, "saved": 0, "iocs": 0, "errors": []}

    # Security-focused Mastodon instances with open public timelines
    instances = ["fosstodon.org", "fosstodon.org", "sigmoid.social"]
    keywords  = ["malware","ransomware","cve","exploit","threat","phishing",
                 "vulnerability","apt","ioc","infosec","breach","zero-day"]

    for instance in instances[:2]:
        try:
            r = _mreq.get(
                f"https://{instance}/api/v1/timelines/public",
                params={"limit": 40, "local": False},
                headers={"User-Agent": "VHunt-CTI/5.0"},
                timeout=15
            )
            if r.status_code != 200:
                stats["errors"].append(f"{instance}: HTTP {r.status_code}")
                continue

            for status in r.json():
                stats["fetched"] += 1
                content = _re.sub(r"<[^>]+>", " ", status.get("content", ""))
                content = _re.sub(r"\s+", " ", content).strip()

                # Only save security-relevant posts
                content_lower = content.lower()
                if not any(kw in content_lower for kw in keywords):
                    continue

                author  = status.get("account", {}).get("acct", "unknown")
                ts      = status.get("created_at", "")
                post_id = str(status.get("id", ""))
                url     = status.get("url", "")

                row_id = save_post(
                    conn=conn, platform="mastodon",
                    post_id=f"{instance}_{post_id}",
                    author=author, content=content, url=url,
                    score=float(status.get("reblogs_count", 0)),
                    timestamp=ts,
                    raw_json={"instance": instance,
                              "favourites": status.get("favourites_count", 0),
                              "tags": [t["name"] for t in status.get("tags", [])]}
                )
                if row_id:
                    stats["saved"] += 1
                    iocs = extract_iocs(content)
                    stats["iocs"] += len(iocs)

        except Exception as e:
            stats["errors"].append(f"{instance}: {str(e)[:80]}")

    return stats


def collect_bluesky(conn, limit: int = 40) -> dict:
    handle   = os.environ.get("BSKY_HANDLE", "")
    password = os.environ.get("BSKY_APP_PASSWORD", "")

    stats = {"platform": "bluesky", "fetched": 0, "saved": 0, "iocs": 0, "errors": []}

    if not handle or not password:
        stats["errors"].append("BSKY_HANDLE / BSKY_APP_PASSWORD not configured")
        return stats

    try:
        from atproto import Client as BskyClient
        client = BskyClient()
        client.login(handle, password)

        BLUESKY_TAGS = [
            "malware", "ransomware", "cve", "exploit", "threatintel",
            "phishing", "vulnerability", "apt", "infosec", "breach",
            "cybersecurity", "ioc", "zeroday", "threatintelligence",
        ]
        for tag in BLUESKY_TAGS:
            try:
                results = client.app.bsky.feed.search_posts(
                    params={"q": f"#{tag}", "limit": min(limit, 100)}
                )
                for post in (results.posts or []):
                    stats["fetched"] += 1
                    content = post.record.text if hasattr(post.record, "text") else ""
                    ts = post.indexed_at or datetime.now(timezone.utc).isoformat()
                    author = post.author.handle if post.author else "unknown"
                    post_id = post.uri.split("/")[-1] if post.uri else str(hash(content))

                    row_id = save_post(
                        conn=conn,
                        platform="bluesky",
                        post_id=post_id,
                        author=author,
                        content=content,
                        url=f"https://bsky.app/profile/{author}/post/{post_id}",
                        score=float(post.like_count or 0),
                        timestamp=str(ts),
                        raw_json={
                            "likes": post.like_count,
                            "reposts": post.repost_count,
                            "replies": post.reply_count,
                            "tag": tag,
                        }
                    )
                    if row_id:
                        stats["saved"] += 1
                        stats["iocs"] += len(extract_iocs(content))

            except Exception as e:
                stats["errors"].append(f"bluesky/#{tag}: {str(e)[:80]}")

    except ImportError:
        stats["errors"].append("atproto not installed — run: pip install atproto --break-system-packages")
    except Exception as e:
        stats["errors"].append(str(e)[:120])

    return stats

# ─────────────────────────────────────────────
# ⑤ RSS / BLOG COLLECTOR
# ─────────────────────────────────────────────
RSS_FEEDS = {
    "Krebs on Security":        "https://krebsonsecurity.com/feed/",
    "Schneier on Security":     "https://www.schneier.com/feed/atom/",
    "SANS ISC":                 "https://isc.sans.edu/rssfeed_full.xml",
    "BleepingComputer":         "https://www.bleepingcomputer.com/feed/",
    "The Hacker News":          "https://feeds.feedburner.com/TheHackersNews",
    "Dark Reading":             "https://www.darkreading.com/rss.xml",
    "Threatpost":               "https://threatpost.com/feed/",
    "SecurityWeek":             "https://feeds.feedburner.com/Securityweek",
    "Recorded Future Blog":     "https://www.recordedfuture.com/feed",
    "Malwarebytes Labs":        "https://www.malwarebytes.com/blog/feed/index.xml",
    "Cisco Talos":              "https://blog.talosintelligence.com/rss/",
    "Microsoft MSRC":           "https://msrc.microsoft.com/blog/feed",
    "Google Project Zero":      "https://googleprojectzero.blogspot.com/feeds/posts/default",
    "CISA Advisories":          "https://www.cisa.gov/uscert/ncas/alerts.xml",
    "NVD CVE Feed":             "https://nvd.nist.gov/feeds/xml/cve/misc/nvd-rss.xml",
    "Exploit-DB":               "https://www.exploit-db.com/rss.xml",
    "Vulhub":                   "https://github.com/vulhub/vulhub/commits/master.atom",
    "AttackIQ Blog":            "https://www.attackiq.com/blog/feed/",
}

def collect_rss(conn, limit: int = 20) -> dict:
    stats = {"platform": "rss", "fetched": 0, "saved": 0, "iocs": 0, "errors": []}

    for source_name, feed_url in RSS_FEEDS.items():
        try:
            feed = feedparser.parse(feed_url)
            for entry in feed.entries[:limit]:
                stats["fetched"] += 1
                title   = entry.get("title", "")
                summary = entry.get("summary", "") or entry.get("description", "")
                content = f"{title}\n{re.sub(r'<[^>]+>', ' ', summary)}"
                link    = entry.get("link", "")
                post_id = hashlib.md5(link.encode()).hexdigest()[:16]

                # Parse timestamp
                ts = ""
                if hasattr(entry, "published_parsed") and entry.published_parsed:
                    ts = datetime(*entry.published_parsed[:6], tzinfo=timezone.utc).isoformat()
                elif hasattr(entry, "updated_parsed") and entry.updated_parsed:
                    ts = datetime(*entry.updated_parsed[:6], tzinfo=timezone.utc).isoformat()

                row_id = save_post(
                    conn=conn,
                    platform="rss",
                    post_id=post_id,
                    author=source_name,
                    content=content,
                    url=link,
                    score=0,
                    timestamp=ts,
                    raw_json={"source": source_name, "feed_url": feed_url}
                )
                if row_id:
                    stats["saved"] += 1
                    stats["iocs"] += len(extract_iocs(content))

        except Exception as e:
            stats["errors"].append(f"rss/{source_name}: {str(e)[:80]}")

    return stats

# ─────────────────────────────────────────────
# ⑥ PASTE SITE MONITOR
# ─────────────────────────────────────────────
PASTE_ENDPOINTS = [
    ("pastebin_scrape",  "https://scrape.pastebin.com/api_scraping.php?limit=100"),
    ("ghostbin",         "https://ghostbin.co/pastes/recent"),
    ("rentry_recent",    "https://rentry.co/api/recent"),
]

def collect_pastes(conn, limit: int = 50) -> dict:
    stats = {"platform": "paste", "fetched": 0, "saved": 0, "iocs": 0, "errors": []}
    keywords = get_active_keywords(conn)

    headers = {"User-Agent": "VHuntSOCINT/1.0 (Security Research)"}

    # Pastebin scrape API (requires Pastebin PRO account for scraping, else use public recent)
    pastebin_key = os.environ.get("PASTEBIN_API_KEY", "")
    pastebin_url = (
        f"https://scrape.pastebin.com/api_scraping.php?limit={limit}"
        if pastebin_key else
        "https://pastebin.com/archive"
    )

    try:
        resp = requests.get(pastebin_url, headers=headers, timeout=15)
        if resp.status_code == 200:
            try:
                pastes = resp.json()
            except Exception:
                pastes = []

            for paste in pastes[:limit]:
                stats["fetched"] += 1
                content = paste.get("scrape_url", "")
                title   = paste.get("title", "untitled")
                author  = paste.get("user", "anonymous")
                paste_key = paste.get("key", "")
                ts = datetime.fromtimestamp(
                    int(paste.get("date", time.time())), tz=timezone.utc
                ).isoformat()

                # Fetch actual paste content
                paste_content = ""
                if paste_key:
                    try:
                        pr = requests.get(
                            f"https://scrape.pastebin.com/api_scrape_item.php?i={paste_key}",
                            headers=headers, timeout=10
                        )
                        if pr.status_code == 200:
                            paste_content = pr.text[:5000]
                    except Exception:
                        pass

                full_content = f"{title}\n{paste_content}"
                hits = match_keywords(full_content, keywords)

                # Only save if has keyword hits or IOCs
                iocs = extract_iocs(full_content)
                if hits or iocs:
                    row_id = save_post(
                        conn=conn,
                        platform="paste",
                        post_id=paste_key or hashlib.md5(full_content.encode()).hexdigest()[:16],
                        author=author,
                        content=full_content[:3000],
                        url=f"https://pastebin.com/{paste_key}",
                        score=float(paste.get("hits", 0)),
                        timestamp=ts,
                        raw_json={"title": title, "syntax": paste.get("syntax", "")}
                    )
                    if row_id:
                        stats["saved"] += 1
                        stats["iocs"] += len(iocs)

    except Exception as e:
        stats["errors"].append(f"pastebin: {str(e)[:80]}")

    return stats

# ─────────────────────────────────────────────
# ⑦ YOUTUBE COLLECTOR
# ─────────────────────────────────────────────
YT_SEARCH_TERMS = [
    "malware analysis", "ransomware tutorial", "exploit poc",
    "zero day vulnerability", "penetration testing", "red team",
    "threat actor", "apt group", "darkweb hacking",
]

def collect_youtube(conn, limit: int = 15) -> dict:
    api_key = os.environ.get("YOUTUBE_API_KEY", "")
    stats = {"platform": "youtube", "fetched": 0, "saved": 0, "iocs": 0, "errors": []}

    if not api_key:
        stats["errors"].append("YOUTUBE_API_KEY not configured")
        return stats

    headers = {"User-Agent": "VHuntSOCINT/1.0"}

    # Get org keywords to search
    org_kws = [r["keyword"] for r in conn.execute(
        "SELECT keyword FROM social_keywords WHERE category='org' AND active=1"
    ).fetchall()]

    search_terms = YT_SEARCH_TERMS + org_kws[:3]

    for term in search_terms:
        try:
            url = (
                f"https://www.googleapis.com/youtube/v3/search"
                f"?part=snippet&q={quote_plus(term)}"
                f"&type=video&order=date&maxResults={limit}"
                f"&key={api_key}"
            )
            resp = requests.get(url, headers=headers, timeout=15)
            if resp.status_code != 200:
                stats["errors"].append(f"youtube/{term}: HTTP {resp.status_code}")
                continue

            data = resp.json()
            for item in data.get("items", []):
                stats["fetched"] += 1
                snippet = item.get("snippet", {})
                video_id = item.get("id", {}).get("videoId", "")
                title    = snippet.get("title", "")
                desc     = snippet.get("description", "")
                content  = f"{title}\n{desc}"
                ts       = snippet.get("publishedAt", "")
                channel  = snippet.get("channelTitle", "")

                row_id = save_post(
                    conn=conn,
                    platform="youtube",
                    post_id=video_id,
                    author=channel,
                    content=content,
                    url=f"https://youtube.com/watch?v={video_id}",
                    score=0,
                    timestamp=ts,
                    raw_json={
                        "video_id": video_id,
                        "channel": channel,
                        "search_term": term,
                        "thumbnail": snippet.get("thumbnails", {}).get("default", {}).get("url", ""),
                    }
                )
                if row_id:
                    stats["saved"] += 1
                    stats["iocs"] += len(extract_iocs(content))

        except Exception as e:
            stats["errors"].append(f"youtube/{term}: {str(e)[:80]}")

    return stats

# ─────────────────────────────────────────────
# ⑧ X / TWITTER COLLECTOR
# ─────────────────────────────────────────────
TWITTER_QUERIES = [
    "#threatintel", "#malware", "#ransomware", "#IOC", "#infosec",
    "#zerodayvulnerability", "#APT", "#databreach", "#OSINT",
    "site:pastebin.com password", "leaked credentials",
]

def collect_twitter(conn, limit: int = 30) -> dict:
    bearer_token = os.environ.get("TWITTER_BEARER_TOKEN", "")
    stats = {"platform": "twitter", "fetched": 0, "saved": 0, "iocs": 0, "errors": []}

    if not bearer_token:
        stats["errors"].append("TWITTER_BEARER_TOKEN not configured — requires X API Basic ($100/mo)")
        return stats

    headers = {
        "Authorization": f"Bearer {bearer_token}",
        "User-Agent": "VHuntSOCINT/1.0"
    }

    org_kws = [r["keyword"] for r in conn.execute(
        "SELECT keyword FROM social_keywords WHERE category='org' AND active=1"
    ).fetchall()]

    queries = TWITTER_QUERIES + [f'"{kw}"' for kw in org_kws[:3]]

    for query in queries:
        try:
            url = "https://api.twitter.com/2/tweets/search/recent"
            params = {
                "query": f"{query} -is:retweet lang:en",
                "max_results": min(limit, 100),
                "tweet.fields": "created_at,author_id,public_metrics,geo,entities",
                "expansions": "author_id",
                "user.fields": "username,name",
            }
            resp = requests.get(url, headers=headers, params=params, timeout=15)
            if resp.status_code != 200:
                stats["errors"].append(f"twitter/{query}: HTTP {resp.status_code}")
                continue

            data = resp.json()
            users = {u["id"]: u["username"] for u in data.get("includes", {}).get("users", [])}

            for tweet in data.get("data", []):
                stats["fetched"] += 1
                content = tweet.get("text", "")
                ts      = tweet.get("created_at", "")
                author  = users.get(tweet.get("author_id", ""), "unknown")
                metrics = tweet.get("public_metrics", {})

                row_id = save_post(
                    conn=conn,
                    platform="twitter",
                    post_id=tweet["id"],
                    author=author,
                    content=content,
                    url=f"https://twitter.com/{author}/status/{tweet['id']}",
                    score=float(metrics.get("like_count", 0)),
                    timestamp=ts,
                    raw_json={
                        "retweets": metrics.get("retweet_count", 0),
                        "likes":    metrics.get("like_count", 0),
                        "replies":  metrics.get("reply_count", 0),
                        "query":    query,
                    }
                )
                if row_id:
                    stats["saved"] += 1
                    stats["iocs"] += len(extract_iocs(content))

        except Exception as e:
            stats["errors"].append(f"twitter/{query}: {str(e)[:80]}")

    return stats

# ─────────────────────────────────────────────
# ⑨ DISCORD COLLECTOR
# ─────────────────────────────────────────────
def collect_discord(conn, limit: int = 50) -> dict:
    bot_token = os.environ.get("DISCORD_BOT_TOKEN", "")
    stats = {"platform": "discord", "fetched": 0, "saved": 0, "iocs": 0, "errors": []}

    if not bot_token:
        stats["errors"].append("DISCORD_BOT_TOKEN not configured")
        return stats

    # Get configured Discord channel IDs from DB
    channel_ids = [r["keyword"] for r in conn.execute(
        "SELECT keyword FROM social_keywords WHERE category='discord_channel' AND active=1"
    ).fetchall()]

    if not channel_ids:
        stats["errors"].append("No Discord channel IDs configured — add via socint settings")
        return stats

    headers = {
        "Authorization": f"Bot {bot_token}",
        "Content-Type": "application/json"
    }

    for channel_id in channel_ids:
        try:
            url = f"https://discord.com/api/v10/channels/{channel_id}/messages?limit={limit}"
            resp = requests.get(url, headers=headers, timeout=15)
            if resp.status_code != 200:
                stats["errors"].append(f"discord/{channel_id}: HTTP {resp.status_code}")
                continue

            messages = resp.json()
            for msg in messages:
                stats["fetched"] += 1
                content = msg.get("content", "")
                if not content:
                    continue

                author_obj = msg.get("author", {})
                author = author_obj.get("username", "unknown")
                ts = msg.get("timestamp", "")

                row_id = save_post(
                    conn=conn,
                    platform="discord",
                    post_id=msg["id"],
                    author=author,
                    content=content,
                    url="",
                    score=float(len(msg.get("reactions", []))),
                    timestamp=ts,
                    raw_json={
                        "channel_id": channel_id,
                        "attachments": len(msg.get("attachments", [])),
                        "embeds": len(msg.get("embeds", [])),
                    }
                )
                if row_id:
                    stats["saved"] += 1
                    stats["iocs"] += len(extract_iocs(content))

        except Exception as e:
            stats["errors"].append(f"discord/{channel_id}: {str(e)[:80]}")

    return stats

# ─────────────────────────────────────────────
# ⑩ LINKEDIN PUBLIC MONITOR (no auth — public search only)
# ─────────────────────────────────────────────
def collect_linkedin_public(conn) -> dict:
    """
    LinkedIn has no public API for post scraping.
    We monitor public company pages via their RSS-equivalent
    and Google News for LinkedIn mentions of target org.
    """
    stats = {"platform": "linkedin", "fetched": 0, "saved": 0, "iocs": 0, "errors": []}

    org_kws = [r["keyword"] for r in conn.execute(
        "SELECT keyword FROM social_keywords WHERE category='org' AND active=1"
    ).fetchall()]

    headers = {"User-Agent": "Mozilla/5.0 (compatible; VHuntSOCINT/1.0)"}

    for kw in org_kws[:5]:
        try:
            # Google News RSS for LinkedIn mentions
            search_url = (
                f"https://news.google.com/rss/search?"
                f"q={quote_plus(kw + ' site:linkedin.com')}&hl=en&gl=US&ceid=US:en"
            )
            feed = feedparser.parse(search_url)
            for entry in feed.entries[:10]:
                stats["fetched"] += 1
                content = f"{entry.get('title','')}\n{re.sub(r'<[^>]+>',' ',entry.get('summary',''))}"
                post_id = hashlib.md5(entry.get("link","").encode()).hexdigest()[:16]
                ts = ""
                if hasattr(entry, "published_parsed") and entry.published_parsed:
                    ts = datetime(*entry.published_parsed[:6], tzinfo=timezone.utc).isoformat()

                row_id = save_post(conn, "linkedin", post_id, "linkedin_public",
                                   content, entry.get("link",""), 0, ts,
                                   {"source": "google_news_linkedin", "keyword": kw})
                if row_id:
                    stats["saved"] += 1

        except Exception as e:
            stats["errors"].append(f"linkedin/{kw}: {str(e)[:80]}")

    return stats

# ─────────────────────────────────────────────
# SOCIAL NETWORK MAPPER
# ─────────────────────────────────────────────
def build_network_map(conn, platform: str = None, days: int = 7) -> dict:
    """
    Build social network connections from co-mentions and reply chains.
    Returns nodes + edges for D3 force graph.
    """
    since = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()

    query = """
        SELECT author, platform, keyword_hits, timestamp
        FROM social_posts
        WHERE timestamp >= ?
        AND ioc_count > 0
    """
    params = [since]
    if platform:
        query += " AND platform=?"
        params.append(platform)

    rows = conn.execute(query, params).fetchall()

    # Build co-occurrence: authors who mention same keywords are connected
    kw_to_authors = defaultdict(set)
    for row in rows:
        hits = json.loads(row["keyword_hits"] or "[]")
        for kw in hits:
            kw_to_authors[kw].add(f"{row['platform']}:{row['author']}")

    edges = defaultdict(float)
    for kw, authors in kw_to_authors.items():
        author_list = list(authors)
        for i in range(len(author_list)):
            for j in range(i + 1, len(author_list)):
                key = tuple(sorted([author_list[i], author_list[j]]))
                edges[key] += 1.0

    nodes = set()
    edge_list = []
    for (src, tgt), weight in edges.items():
        if weight >= 2:
            nodes.add(src)
            nodes.add(tgt)
            edge_list.append({"source": src, "target": tgt, "weight": round(weight, 1)})

            # Save to DB
            try:
                conn.execute("""
                    INSERT OR REPLACE INTO social_network_map
                    (source_handle, target_handle, platform, relation_type, weight, first_seen, last_seen)
                    VALUES (?,?,?,?,?,?,?)
                """, (src, tgt, "cross_platform", "co_mention", weight,
                      since, datetime.now(timezone.utc).isoformat()))
            except Exception:
                pass

    conn.commit()

    node_list = [{"id": n, "platform": n.split(":")[0] if ":" in n else "unknown"} for n in nodes]
    return {"nodes": node_list, "edges": edge_list, "total_nodes": len(node_list), "total_edges": len(edge_list)}

# ─────────────────────────────────────────────
# MASTER SCAN — runs all collectors
# ─────────────────────────────────────────────
def run_all_collectors(conn, platforms: list = None) -> dict:
    """
    Run all platform collectors.
    platforms: list of platform names to run, or None for all.
    """
    all_platforms = {
        "reddit":   collect_reddit,
        "telegram": collect_telegram,
        "mastodon": collect_mastodon,
        "bluesky":  collect_bluesky,
        "rss":      collect_rss,
        "paste":    collect_pastes,
        "youtube":  collect_youtube,
        "twitter":  collect_twitter,
        "discord":  collect_discord,
        "linkedin": collect_linkedin_public,
    }

    if platforms:
        run = {k: v for k, v in all_platforms.items() if k in platforms}
    else:
        run = all_platforms

    results = {}
    total_fetched = 0
    total_saved   = 0
    total_iocs    = 0

    for name, fn in run.items():
        logger.info(f"[SOCINT] Collecting from {name}...")
        try:
            r = fn(conn)
            results[name] = r
            total_fetched += r.get("fetched", 0)
            total_saved   += r.get("saved", 0)
            total_iocs    += r.get("iocs", 0)
        except Exception as e:
            results[name] = {"platform": name, "fetched": 0, "saved": 0, "iocs": 0, "errors": [str(e)]}

    # Build network map after collecting
    try:
        network = build_network_map(conn)
        results["network_map"] = network
    except Exception as e:
        results["network_map"] = {"error": str(e)}

    results["summary"] = {
        "total_fetched": total_fetched,
        "total_saved":   total_saved,
        "total_iocs":    total_iocs,
        "platforms_run": list(run.keys()),
        "run_at":        datetime.now(timezone.utc).isoformat(),
    }

    return results

# ─────────────────────────────────────────────
# QUERY HELPERS (used by Flask routes)
# ─────────────────────────────────────────────
def get_recent_posts(conn, limit: int = 100, platform: str = None,
                     min_relevance: float = 0.0, hours: int = 24) -> list:
    since = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()
    query = "SELECT * FROM social_posts WHERE fetched_at >= ?"
    params = [since]
    if platform:
        query += " AND platform=?"
        params.append(platform)
    if min_relevance > 0:
        query += " AND relevance >= ?"
        params.append(min_relevance)
    query += " ORDER BY relevance DESC, fetched_at DESC LIMIT ?"
    params.append(limit)
    rows = conn.execute(query, params).fetchall()
    return [dict(r) for r in rows]

def get_social_iocs(conn, limit: int = 200, imported: bool = False) -> list:
    query = """
        SELECT si.*, sp.platform, sp.author, sp.url as post_url
        FROM social_iocs si
        LEFT JOIN social_posts sp ON si.post_id = sp.id
        WHERE si.imported_to_iocs=?
        ORDER BY si.confidence DESC, si.extracted_at DESC
        LIMIT ?
    """
    rows = conn.execute(query, [1 if imported else 0, limit]).fetchall()
    return [dict(r) for r in rows]

def get_alerts(conn, limit: int = 50, unacked: bool = True) -> list:
    query = "SELECT * FROM social_alerts"
    params = []
    if unacked:
        query += " WHERE acknowledged=0"
    query += " ORDER BY created_at DESC LIMIT ?"
    params.append(limit)
    rows = conn.execute(query, params).fetchall()
    return [dict(r) for r in rows]

def get_platform_stats(conn) -> dict:
    rows = conn.execute("""
        SELECT platform,
               COUNT(*) as total_posts,
               SUM(ioc_count) as total_iocs,
               AVG(relevance) as avg_relevance,
               MAX(fetched_at) as last_fetch
        FROM social_posts
        GROUP BY platform
    """).fetchall()
    return {r["platform"]: dict(r) for r in rows}

def get_identity(conn, handle: str, platform: str) -> Optional[dict]:
    row = conn.execute(
        "SELECT * FROM social_identities WHERE handle=? AND platform=?",
        (handle, platform)
    ).fetchone()
    return dict(row) if row else None

def get_top_identities(conn, limit: int = 50) -> list:
    rows = conn.execute("""
        SELECT * FROM social_identities
        ORDER BY risk_score DESC, post_count DESC
        LIMIT ?
    """, (limit,)).fetchall()
    return [dict(r) for r in rows]

def add_keyword(conn, keyword: str, category: str = "org") -> bool:
    try:
        conn.execute(
            "INSERT OR IGNORE INTO social_keywords (keyword, category) VALUES (?,?)",
            (keyword, category)
        )
        conn.commit()
        return True
    except Exception:
        return False

def delete_keyword(conn, keyword_id: int) -> bool:
    try:
        conn.execute("DELETE FROM social_keywords WHERE id=?", (keyword_id,))
        conn.commit()
        return True
    except Exception:
        return False

def acknowledge_alert(conn, alert_id: int) -> bool:
    try:
        conn.execute("UPDATE social_alerts SET acknowledged=1 WHERE id=?", (alert_id,))
        conn.commit()
        return True
    except Exception:
        return False

def import_ioc_to_main(conn, social_ioc_id: int) -> bool:
    """Manually import a social IOC to the main iocs table."""
    row = conn.execute(
        "SELECT * FROM social_iocs WHERE id=?", (social_ioc_id,)
    ).fetchone()
    if not row:
        return False
    try:
        conn.execute("""
            INSERT OR IGNORE INTO iocs (type, value, source, severity, confidence, tags)
            VALUES (?,?,?,?,?,?)
        """, (
            row["ioc_type"], row["ioc_value"],
            f"socint:{row['platform']}", "medium",
            row["confidence"], "socint,manual_import"
        ))
        conn.execute("UPDATE social_iocs SET imported_to_iocs=1 WHERE id=?", (social_ioc_id,))
        conn.commit()
        return True
    except Exception:
        return False

# ─────────────────────────────────────────────
# INSTALL DEPENDENCIES
# ─────────────────────────────────────────────
REQUIRED_PACKAGES = [
    "praw",
    "telethon",
    "Mastodon.py",
    "atproto",
    "feedparser",
    "requests",
]

def check_dependencies() -> dict:
    status = {}
    for pkg in REQUIRED_PACKAGES:
        import_name = pkg.lower().replace(".", "").replace("-", "_")
        if pkg == "Mastodon.py":
            import_name = "mastodon"
        elif pkg == "atproto":
            import_name = "atproto"
        try:
            __import__(import_name)
            status[pkg] = "installed"
        except ImportError:
            status[pkg] = "missing"
    return status

# ─────────────────────────────────────────────
# INIT
# ─────────────────────────────────────────────
if __name__ == "__main__":
    init_db()
    conn = get_db()
    print("[SOCINT] DB initialized")
    print("[SOCINT] Dependency check:", check_dependencies())
    stats = run_all_collectors(conn)
    print(json.dumps(stats["summary"], indent=2))
    conn.close()
