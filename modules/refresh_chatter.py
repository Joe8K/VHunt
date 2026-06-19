import sqlite3, datetime, sys
sys.path.insert(0, "/opt/vhunt")
sys.path.insert(0, "/opt/vhunt/modules")

conn = sqlite3.connect("/opt/vhunt/data/vhunt.db", timeout=60)
conn.execute("PRAGMA journal_mode=WAL")
conn.execute("PRAGMA busy_timeout=30000")
conn.execute("DELETE FROM dw_chatter")
conn.commit()

keywords = [r[0] for r in conn.execute("SELECT keyword FROM dw_chatter_keywords").fetchall()]
for kw in keywords:
    news_rows = conn.execute("SELECT title, source, published FROM news_feed WHERE LOWER(title) LIKE ? OR LOWER(summary) LIKE ? ORDER BY published DESC LIMIT 10", (f"%{kw.lower()}%", f"%{kw.lower()}%")).fetchall()
    social_rows = conn.execute("SELECT content, platform, timestamp FROM social_posts WHERE LOWER(content) LIKE ? ORDER BY timestamp DESC LIMIT 10", (f"%{kw.lower()}%",)).fetchall()
    total = len(news_rows) + len(social_rows)
    if total == 0:
        continue
    parts = [r[0][:120] for r in news_rows[:3]] + [r[0][:120] for r in social_rows[:2]]
    context = " | ".join(filter(None, parts))[:500]
    severity = "CRITICAL" if total >= 15 else "HIGH" if total >= 5 else "MEDIUM"
    velocity = round(total / 3.0, 1)
    spike = 1 if total >= 5 else 0
    now = datetime.datetime.now(datetime.UTC).isoformat()
    conn.execute("INSERT OR IGNORE INTO dw_chatter (source, keyword, mention_count, velocity, spike_detected, severity, context, detected_at) VALUES (?,?,?,?,?,?,?,?)", ("news_feed+social_posts", kw, total, velocity, spike, severity, context, now))

conn.commit()
total_rows = conn.execute("SELECT COUNT(*) FROM dw_chatter").fetchone()[0]
conn.close()
print(f"[{datetime.datetime.now()}] Chatter refreshed: {total_rows} entries")
