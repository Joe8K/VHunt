"""V Hunt Feed Aggregator Service"""
import asyncio, aiohttp, json, logging
import aiosqlite
from datetime import datetime
from core.config import settings

logger = logging.getLogger("vhunt.feeds")

async def get_live_stats():
    return {"status": "operational", "last_run": datetime.utcnow().isoformat()}

async def fetch_threatfox_recent():
    """Fetch recent IOCs from ThreatFox"""
    try:
        payload = {"query": "get_iocs", "days": 1}
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=20)) as s:
            async with s.post("https://threatfox-api.abuse.ch/api/v1/", json=payload) as r:
                data = await r.json()
        iocs = data.get("data", [])
        async with aiosqlite.connect(settings.DB_PATH) as db:
            for ioc in iocs[:50]:
                await db.execute("""
                    INSERT OR IGNORE INTO feed_events (source, event_type, severity, title, data, timestamp)
                    VALUES (?,?,?,?,?,?)
                """, ("ThreatFox", "ioc", "HIGH", 
                      f"{ioc.get('ioc_type','')} - {ioc.get('malware_printable','')}",
                      json.dumps(ioc), 
                      ioc.get("first_seen", datetime.utcnow().isoformat())))
                # Also upsert into iocs table
                await db.execute("""
                    INSERT OR IGNORE INTO iocs (value, type, verdict, severity, confidence, tags, sources, first_seen, last_seen, created_at)
                    VALUES (?,?,?,?,?,?,?,?,?,?)
                """, (ioc.get("ioc",""), ioc.get("ioc_type",""), "malicious", "HIGH",
                      ioc.get("confidence_level", 75),
                      json.dumps(ioc.get("tags") or []),
                      json.dumps(["ThreatFox"]),
                      ioc.get("first_seen",""), ioc.get("last_seen",""),
                      datetime.utcnow()))
            await db.commit()
        logger.info(f"ThreatFox: ingested {min(len(iocs),50)} IOCs")
    except Exception as e:
        logger.warning(f"ThreatFox feed error: {e}")

async def fetch_urlhaus_recent():
    """Fetch recent malicious URLs from URLHaus"""
    try:
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=20)) as s:
            async with s.get("https://urlhaus-api.abuse.ch/v1/urls/recent/") as r:
                data = await r.json()
        urls = data.get("urls", [])
        async with aiosqlite.connect(settings.DB_PATH) as db:
            for u in urls[:30]:
                await db.execute("""
                    INSERT OR IGNORE INTO feed_events (source, event_type, severity, title, data, timestamp)
                    VALUES (?,?,?,?,?,?)
                """, ("URLHaus", "malicious_url", "MEDIUM",
                      f"Malicious URL: {u.get('url','')[:100]}",
                      json.dumps(u), u.get("date_added", datetime.utcnow().isoformat())))
            await db.commit()
        logger.info(f"URLHaus: ingested {min(len(urls),30)} URLs")
    except Exception as e:
        logger.warning(f"URLHaus feed error: {e}")

async def fetch_malwarebazaar_recent():
    """Fetch recent malware samples from MalwareBazaar"""
    try:
        payload = {"query": "get_recent", "selector": "100"}
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=20)) as s:
            async with s.post("https://mb-api.abuse.ch/api/v1/", data=payload) as r:
                data = await r.json()
        samples = data.get("data", [])
        async with aiosqlite.connect(settings.DB_PATH) as db:
            for s_data in samples[:20]:
                await db.execute("""
                    INSERT OR IGNORE INTO feed_events (source, event_type, severity, title, data, timestamp)
                    VALUES (?,?,?,?,?,?)
                """, ("MalwareBazaar", "malware_sample", "HIGH",
                      f"Malware: {s_data.get('signature','Unknown')} ({s_data.get('file_type','')})",
                      json.dumps({k: s_data[k] for k in ["sha256_hash","signature","file_type","reporter"] if k in s_data}),
                      s_data.get("first_seen", datetime.utcnow().isoformat())))
            await db.commit()
        logger.info(f"MalwareBazaar: ingested {min(len(samples),20)} samples")
    except Exception as e:
        logger.warning(f"MalwareBazaar feed error: {e}")

async def run_all_feeds():
    """Run all feed collectors"""
    logger.info("Running feed collection cycle...")
    await asyncio.gather(
        fetch_threatfox_recent(),
        fetch_urlhaus_recent(),
        fetch_malwarebazaar_recent(),
        return_exceptions=True
    )
    logger.info("Feed collection cycle complete")

async def start_scheduler():
    """Start background feed scheduler"""
    async def _loop():
        # Initial run
        await run_all_feeds()
        while True:
            await asyncio.sleep(settings.FEED_INTERVAL)
            await run_all_feeds()

    asyncio.create_task(_loop())
    logger.info(f"Feed scheduler started (interval: {settings.FEED_INTERVAL}s)")
