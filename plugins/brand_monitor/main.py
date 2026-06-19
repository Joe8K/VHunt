import sys, sqlite3
sys.path.insert(0, '/opt/vhunt')

def run(input_data: dict, config: dict) -> dict:
    try:
        conn = sqlite3.connect('/opt/vhunt/data/vhunt.db', timeout=10)
        rows = conn.execute("SELECT lookalike_domain, original_domain, phishing_score, risk_level, first_seen FROM brand_lookalikes ORDER BY first_seen DESC LIMIT 20").fetchall()
        conn.close()
        lookalikes = [{"lookalike": r[0], "original": r[1], "phishing_score": r[2], "risk": r[3], "seen": r[4]} for r in rows]
        return {"status": "ok", "count": len(lookalikes), "lookalikes": lookalikes}
    except Exception as e:
        return {"status": "error", "error": str(e)}
