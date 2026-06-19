import sys, sqlite3
sys.path.insert(0, '/opt/vhunt')

def run(input_data: dict, config: dict) -> dict:
    try:
        conn = sqlite3.connect('/opt/vhunt/data/vhunt.db', timeout=10)
        rows = conn.execute("SELECT title, source, published FROM news_feed ORDER BY published DESC LIMIT 20").fetchall()
        conn.close()
        articles = [{"title": r[0], "source": r[1], "date": r[2]} for r in rows]
        return {"status": "ok", "count": len(articles), "articles": articles}
    except Exception as e:
        return {"status": "error", "error": str(e)}
