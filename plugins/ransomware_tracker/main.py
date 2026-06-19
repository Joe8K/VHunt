import sys, sqlite3
sys.path.insert(0, '/opt/vhunt')

def run(input_data: dict, config: dict) -> dict:
    try:
        conn = sqlite3.connect('/opt/vhunt/data/vhunt.db', timeout=10)
        rows = conn.execute("SELECT group_name, victim_name, victim_country, published_at FROM dw_ransomware_victims ORDER BY published_at DESC LIMIT 20").fetchall()
        conn.close()
        victims = [{"group": r[0], "victim": r[1], "country": r[2], "date": r[3]} for r in rows]
        return {"status": "ok", "count": len(victims), "victims": victims}
    except Exception as e:
        return {"status": "error", "error": str(e)}
