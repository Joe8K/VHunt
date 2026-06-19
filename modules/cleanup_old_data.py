#!/usr/bin/env python3
"""Auto-cleanup old data to prevent DB bloat and memory issues."""
import sqlite3, datetime

conn = sqlite3.connect('/opt/vhunt/data/vhunt.db', timeout=30)
conn.execute('PRAGMA journal_mode=WAL')
conn.execute('PRAGMA busy_timeout=10000')

now = datetime.datetime.now().isoformat()

# Delete predictions older than 7 days
pred_deleted = conn.execute(
    "DELETE FROM predictions WHERE generated_at < datetime('now', '-7 days')"
).rowcount

# Delete news older than 30 days
news_deleted = conn.execute(
    "DELETE FROM news_feed WHERE published < datetime('now', '-30 days')"
).rowcount

# Delete social posts older than 14 days
social_deleted = conn.execute(
    "DELETE FROM social_posts WHERE timestamp < datetime('now', '-14 days')"
).rowcount

# Delete old IOCs older than 90 days with low confidence
ioc_deleted = conn.execute(
    "DELETE FROM iocs WHERE last_seen < datetime('now', '-90 days') AND confidence < 50"
).rowcount

# Vacuum to reclaim space
conn.execute('VACUUM')
conn.commit()
conn.close()

print(f"[{now}] Cleanup done:")
print(f"  Predictions deleted: {pred_deleted}")
print(f"  News deleted: {news_deleted}")
print(f"  Social posts deleted: {social_deleted}")
print(f"  Old low-confidence IOCs deleted: {ioc_deleted}")
