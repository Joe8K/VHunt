"""V Hunt - Remaining Routers"""
# actors.py
from fastapi import APIRouter as _AR
import aiosqlite, json
from core.config import settings as _cfg
from datetime import datetime

# ── Actors ─────────────────────────────────────────────────────────────────────
router = _AR()

@router.get("/")
async def list_actors(severity: str = None, limit: int = 50):
    async with aiosqlite.connect(_cfg.DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        if severity:
            cur = await db.execute(
                "SELECT * FROM threat_actors WHERE severity=? ORDER BY active_campaigns DESC LIMIT ?",
                (severity.upper(), limit))
        else:
            cur = await db.execute(
                "SELECT * FROM threat_actors ORDER BY active_campaigns DESC LIMIT ?", (limit,))
        rows = await cur.fetchall()
    result = []
    for r in rows:
        d = dict(r)
        d["aliases"] = json.loads(d.get("aliases") or "[]")
        d["techniques"] = json.loads(d.get("techniques") or "[]")
        result.append(d)
    return result

@router.get("/{name}")
async def get_actor(name: str):
    async with aiosqlite.connect(_cfg.DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        cur = await db.execute("SELECT * FROM threat_actors WHERE name LIKE ?", (f"%{name}%",))
        row = await cur.fetchone()
    if not row:
        from fastapi import HTTPException
        raise HTTPException(404, "Actor not found")
    d = dict(row)
    d["aliases"] = json.loads(d.get("aliases") or "[]")
    d["techniques"] = json.loads(d.get("techniques") or "[]")
    return d
