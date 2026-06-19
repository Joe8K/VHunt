import sys, sqlite3
sys.path.insert(0, '/opt/vhunt')

def run(input_data: dict, config: dict) -> dict:
    try:
        conn = sqlite3.connect('/opt/vhunt/data/vhunt.db', timeout=10)
        rows = conn.execute("SELECT id, seed, status, created_at FROM mutation_jobs ORDER BY created_at DESC LIMIT 10").fetchall()
        conn.close()
        jobs = [{"id": r[0], "seed": r[1], "status": r[2], "date": r[3]} for r in rows]
        return {"status": "ok", "recent_jobs": len(jobs), "jobs": jobs}
    except Exception as e:
        return {"status": "error", "error": str(e)}
