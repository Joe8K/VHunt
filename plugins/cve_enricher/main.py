import sys, sqlite3
sys.path.insert(0, '/opt/vhunt')

def run(input_data: dict, config: dict) -> dict:
    try:
        cve_id = input_data.get("cve_id", "")
        conn = sqlite3.connect('/opt/vhunt/data/vhunt.db', timeout=10)
        if cve_id:
            row = conn.execute("SELECT cve_id, description, cvss_score, epss_score, severity, published FROM vulnerabilities WHERE cve_id=? LIMIT 1", (cve_id,)).fetchone()
        else:
            row = conn.execute("SELECT cve_id, description, cvss_score, epss_score, severity, published FROM vulnerabilities ORDER BY published DESC LIMIT 1").fetchone()
        conn.close()
        if row:
            return {"status": "ok", "cve_id": row[0], "description": row[1], "cvss": row[2], "epss": row[3], "severity": row[4], "published": row[5]}
        return {"status": "ok", "result": "No CVE found"}
    except Exception as e:
        return {"status": "error", "error": str(e)}
