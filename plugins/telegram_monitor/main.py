import sys, sqlite3
sys.path.insert(0, '/opt/vhunt')

def run(input_data: dict, config: dict) -> dict:
    try:
        conn = sqlite3.connect('/opt/vhunt/data/vhunt.db', timeout=10)
        rows = conn.execute("SELECT channel, ioc_value, ioc_type, context, created_at FROM tg_iocs ORDER BY created_at DESC LIMIT 20").fetchall()
        conn.close()
        iocs = [{"channel": r[0], "ioc": r[1], "type": r[2], "context": r[3], "date": r[4]} for r in rows]
        return {"status": "ok", "count": len(iocs), "iocs": iocs}
    except Exception as e:
        return {"status": "error", "error": str(e)}
