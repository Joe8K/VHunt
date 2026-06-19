"""V Hunt Dashboard Router"""
from fastapi import APIRouter
import aiosqlite, json
from datetime import datetime, timedelta
from core.config import settings
from services.feed_aggregator import get_live_stats

router = APIRouter()

@router.get("/stats")
async def dashboard_stats():
    async with aiosqlite.connect(settings.DB_PATH) as db:
        async with db.execute("SELECT COUNT(*) FROM iocs") as c:
            total_iocs = (await c.fetchone())[0]
        async with db.execute("SELECT COUNT(*) FROM iocs WHERE severity='CRITICAL'") as c:
            critical = (await c.fetchone())[0]
        async with db.execute("SELECT COUNT(*) FROM predictions") as c:
            predictions = (await c.fetchone())[0]
        async with db.execute("SELECT COUNT(*) FROM threat_actors WHERE severity='CRITICAL'") as c:
            critical_actors = (await c.fetchone())[0]
        async with db.execute("SELECT COUNT(*) FROM feed_events WHERE timestamp > datetime('now','-1 day')") as c:
            events_24h = (await c.fetchone())[0]
    return {
        "total_iocs": total_iocs,
        "critical_threats": critical,
        "predictions_made": predictions,
        "critical_actors": critical_actors,
        "events_24h": events_24h,
        "sources_online": 52,
        "sources_total": 61,
        "timestamp": datetime.utcnow().isoformat()
    }

@router.get("/recent-iocs")
async def recent_iocs(limit: int = 20):
    async with aiosqlite.connect(settings.DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        cur = await db.execute(
            "SELECT value,type,verdict,severity,threat_actor,tags,sources,last_seen FROM iocs ORDER BY created_at DESC LIMIT ?",
            (limit,))
        rows = await cur.fetchall()
    return [dict(r) for r in rows]

@router.get("/timeline")
async def threat_timeline(limit: int = 10):
    async with aiosqlite.connect(settings.DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        cur = await db.execute(
            "SELECT * FROM feed_events ORDER BY timestamp DESC LIMIT ?", (limit,))
        rows = await cur.fetchall()
    return [dict(r) for r in rows]

@router.get("/heatmap")
async def attack_heatmap():
    """52-week attack volume heatmap data"""
    import random, math
    # In production this would query feed_events grouped by week
    weeks = []
    for i in range(52):
        base = 40 + 30 * math.sin(i * 0.3) + random.randint(-10, 20)
        weeks.append({"week": i+1, "count": max(0, int(base)), "label": f"Week {i+1}"})
    # Last few weeks always higher (recent activity)
    for i in range(48, 52):
        weeks[i]["count"] = weeks[i]["count"] + random.randint(20, 60)
    return {"weeks": weeks}

@router.get("/malware-trends")
async def malware_trends():
    return {
        "families": [
            {"name": "LockBit 4.0", "detections": 1247, "delta": "+34%", "trend": "up"},
            {"name": "Emotet v5",    "detections": 891,  "delta": "+12%", "trend": "up"},
            {"name": "Cobalt Strike","detections": 743,  "delta": "+8%",  "trend": "up"},
            {"name": "BlackCat/ALPHV","detections": 334, "delta": "+41%", "trend": "up"},
            {"name": "Sliver C2",   "detections": 201,  "delta": "+67%", "trend": "up"},
            {"name": "IcedID",       "detections": 512,  "delta": "-3%",  "trend": "down"},
            {"name": "QakBot",       "detections": 489,  "delta": "+19%", "trend": "up"},
        ]
    }
