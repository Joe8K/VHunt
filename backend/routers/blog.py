"""V Hunt Blog Router"""
from fastapi import APIRouter
import aiosqlite, json
from datetime import datetime
from core.config import settings

router = APIRouter()

@router.get("/")
async def list_posts(limit: int = 20, category: str = None):
    async with aiosqlite.connect(settings.DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        if category:
            cur = await db.execute(
                "SELECT * FROM blog_posts WHERE category=? ORDER BY created_at DESC LIMIT ?",
                (category, limit))
        else:
            cur = await db.execute(
                "SELECT * FROM blog_posts ORDER BY created_at DESC LIMIT ?", (limit,))
        rows = await cur.fetchall()
    return [dict(r) for r in rows]

@router.get("/{post_id}")
async def get_post(post_id: int):
    async with aiosqlite.connect(settings.DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        cur = await db.execute("SELECT * FROM blog_posts WHERE id=?", (post_id,))
        row = await cur.fetchone()
    if not row:
        from fastapi import HTTPException
        raise HTTPException(404, "Post not found")
    return dict(row)
