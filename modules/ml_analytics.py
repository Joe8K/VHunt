"""
V Hunt — ML Analytics v3.0
Anomaly detection, NLP news classifier, IOC triage, Executive briefing
"""
import sqlite3, json, math, re
from datetime import datetime, timezone, timedelta
from collections import Counter
from modules.ai_provider import call_ai

DB = "/opt/vhunt/data/vhunt.db"

def get_db():
    conn = sqlite3.connect(DB, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn

def _now(): return datetime.now(timezone.utc).isoformat()

def detect_ioc_velocity_anomaly() -> dict:
    """Isolation Forest-style anomaly detection on IOC velocity."""
    conn = get_db(); c = conn.cursor()
    # Get hourly IOC counts for last 72 hours
    rows = c.execute("""SELECT strftime('%Y-%m-%d %H:00', created_at) as hour,
        COUNT(*) as cnt FROM iocs
        WHERE created_at > datetime('now','-72 hours')
        GROUP BY hour ORDER BY hour""").fetchall()
    conn.close()
    if len(rows) < 5:
        return {"status":"insufficient_data","anomalies":[]}
    counts = [r[1] for r in rows]
    hours  = [r[0] for r in rows]
    mean   = sum(counts) / len(counts)
    variance = sum((x - mean)**2 for x in counts) / len(counts)
    std    = math.sqrt(variance) if variance > 0 else 1
    # Z-score based anomaly detection
    anomalies = []
    for i, (hour, cnt) in enumerate(zip(hours, counts)):
        z = abs(cnt - mean) / std if std > 0 else 0
        if z > 2.0:
            anomalies.append({
                "hour":     hour,
                "count":    cnt,
                "zscore":   round(z, 2),
                "severity": "CRITICAL" if z > 3 else "HIGH",
                "deviation": f"{cnt/mean:.1f}x baseline",
            })
    baseline_trend = "increasing" if counts[-1] > counts[0] else "decreasing" if counts[-1] < counts[0] else "stable"
    return {
        "status":       "ok",
        "anomalies":    anomalies,
        "mean_per_hour":round(mean, 1),
        "std_dev":      round(std, 1),
        "trend":        baseline_trend,
        "total_hours":  len(counts),
        "alert":        len(anomalies) > 0,
    }

def classify_news_articles(limit: int = 50) -> dict:
    """NLP-powered news classification into threat categories."""
    conn = get_db(); c = conn.cursor()
    articles = c.execute("""SELECT id, title, summary FROM news_feed
        WHERE fetched_at > datetime('now','-24 hours') LIMIT ?""", (limit,)).fetchall()
    conn.close()
    if not articles:
        return {"classified": 0, "categories": {}}
    # Rule-based fast classification
    categories = {
        "Ransomware":       ["ransomware","ransom","encrypt","decrypt","lockbit","blackcat","cl0p"],
        "APT":              ["apt","nation-state","espionage","advanced persistent","state-sponsored"],
        "Phishing":         ["phish","credential","spear","bec","business email","vishing"],
        "Vulnerability":    ["cve","patch","zero-day","0day","exploit","vulnerability","rce","sqli"],
        "Data Breach":      ["breach","leaked","stolen","exfiltrat","data exposed","dump"],
        "DDoS":             ["ddos","denial of service","botnet","flood","amplification"],
        "Malware":          ["malware","trojan","backdoor","rat","keylogger","stealer","wiper"],
        "Supply Chain":     ["supply chain","third-party","vendor","npm","pypi","ci/cd"],
        "Critical Infra":   ["critical infrastructure","ics","scada","ot","industrial","power grid"],
        "AI Threats":       ["ai attack","llm","deepfake","generative ai","chatgpt weaponized"],
    }
    classified = []
    category_counts = Counter()
    for art in articles:
        title = (art["title"] or "").lower()
        summary = (art["summary"] or "").lower()
        text  = f"{title} {summary}"
        found_cats = []
        for cat, keywords in categories.items():
            if any(kw in text for kw in keywords):
                found_cats.append(cat)
        if not found_cats:
            found_cats = ["General Security"]
        category_counts.update(found_cats)
        classified.append({"id": art["id"], "title": art["title"], "categories": found_cats})
    return {
        "classified":  len(classified),
        "categories":  dict(category_counts.most_common()),
        "articles":    classified[:20],
    }

def triage_new_iocs(limit: int = 20) -> dict:
    """AI-powered batch IOC triage."""
    conn = get_db(); c = conn.cursor()
    iocs = c.execute("""SELECT id, value, type, source FROM iocs
        WHERE created_at > datetime('now','-2 hours')
        AND (severity IS NULL OR severity='')
        ORDER BY id DESC LIMIT ?""", (limit,)).fetchall()
    conn.close()
    if not iocs:
        return {"triaged": 0, "results": []}
    ioc_list = [{"value":r["value"],"type":r["type"],"source":r["source"]} for r in iocs]
    prompt = f"""Triage these IOCs rapidly. For each, give: severity (CRITICAL/HIGH/MEDIUM/LOW), threat_type, confidence (0-100).

IOCs: {json.dumps(ioc_list[:20])}

Return JSON array (same order):
[{{"value":"...","severity":"HIGH","threat_type":"C2|Phishing|Malware|Scanner|Unknown","confidence":75,"action":"Block|Monitor|Investigate|Whitelist"}}]
Return ONLY the JSON array."""
    try:
        raw = call_ai(prompt, max_tokens=2000, task="correlate")
        m   = re.search(r'\[.*\]', raw, re.DOTALL)
        results = json.loads(m.group()) if m else []
        # Update DB
        conn2 = get_db(); c2 = conn2.cursor()
        for i, ioc_row in enumerate(iocs):
            if i < len(results):
                res = results[i]
                c2.execute("UPDATE iocs SET severity=? WHERE id=?",
                           (res.get("severity","MEDIUM"), ioc_row["id"]))
        conn2.commit(); conn2.close()
        return {"triaged": len(results), "results": results}
    except Exception as e:
        return {"triaged": 0, "error": str(e)}

def generate_executive_briefing() -> dict:
    """Generate AI executive briefing — weekly summary for leadership."""
    conn = get_db(); c = conn.cursor()
    # Gather stats
    new_iocs    = c.execute("SELECT COUNT(*) FROM iocs WHERE created_at > datetime('now','-7 days')").fetchone()[0]
    crit_preds  = c.execute("SELECT COUNT(*) FROM predictions WHERE prediction_type='CRITICAL' AND generated_at > datetime('now','-7 days')").fetchone()[0]
    new_victims = c.execute("SELECT COUNT(*) FROM dw_ransomware_victims WHERE created_at > datetime('now','-7 days')").fetchone()[0]
    top_actors  = c.execute("SELECT threat_actor, COUNT(*) FROM iocs WHERE threat_actor!='' GROUP BY threat_actor ORDER BY COUNT(*) DESC LIMIT 5").fetchall()
    top_malware = c.execute("SELECT malware_family, COUNT(*) FROM iocs WHERE malware_family!='' GROUP BY malware_family ORDER BY COUNT(*) DESC LIMIT 5").fetchall()
    crit_cves   = c.execute("SELECT cve_id, cvss_score FROM vulnerabilities WHERE severity='CRITICAL' ORDER BY cvss_score DESC LIMIT 5").fetchall()
    open_risks  = c.execute("SELECT COUNT(*) FROM grc_risks WHERE status='Open' AND risk_level IN ('CRITICAL','HIGH')").fetchone()[0]
    conn.close()
    prompt = f"""You are a CISO writing a weekly executive threat briefing for the Board.
Be concise, strategic, and non-technical. Focus on business impact.

THREAT DATA THIS WEEK:
- New IOCs: {new_iocs:,}
- Critical Attack Predictions: {crit_preds}
- New Ransomware Victims (industry): {new_victims}
- Top Threat Actors: {[(r[0],r[1]) for r in top_actors]}
- Top Malware: {[(r[0],r[1]) for r in top_malware]}
- Critical CVEs: {[(r[0],r[1]) for r in crit_cves]}
- Open Critical/High Risks (GRC): {open_risks}

Generate executive briefing JSON:
{{"executive_summary":"3-4 sentences, board-level","threat_level":"CRITICAL|HIGH|MEDIUM|LOW","business_impact":["impact1","impact2","impact3"],"key_threats":[{{"threat":"name","business_risk":"financial/operational/reputational","recommended_action":"brief"}}],"metrics_snapshot":{{"iocs":0,"predictions":0,"ransomware_victims":0}},"immediate_actions":["action1 — by whom","action2"],"30_day_outlook":"brief forecast","investment_recommendation":"brief","risk_posture_change":"Improving|Stable|Deteriorating","tlp":"TLP:AMBER","classification":"CONFIDENTIAL"}}"""
    try:
        raw = call_ai(prompt, max_tokens=2000, task="predict")
        m   = re.search(r'\{.*\}', raw, re.DOTALL)
        result = json.loads(m.group()) if m else {"raw": raw}
        result["generated_at"]  = _now()
        result["data_period"]   = "Last 7 days"
        return result
    except Exception as e:
        return {"error": str(e)}

def predict_cve_exploitation(cve_id: str) -> dict:
    """Predict likelihood of CVE exploitation using EPSS + threat context."""
    conn = get_db(); c = conn.cursor()
    vuln = c.execute("SELECT * FROM vulnerabilities WHERE cve_id=?", (cve_id,)).fetchone()
    ioc_mentions = c.execute("SELECT COUNT(*) FROM iocs WHERE source LIKE ? OR value LIKE ?",
                             (f'%{cve_id}%', f'%{cve_id}%')).fetchone()[0]
    news_mentions = c.execute("SELECT COUNT(*) FROM news_feed WHERE title LIKE ?",
                              (f'%{cve_id}%',)).fetchone()[0]
    conn.close()
    if not vuln:
        return {"cve_id": cve_id, "error": "Not in local DB"}
    v = dict(vuln)
    # Score calculation
    score  = 0
    factors = []
    if v.get("exploit_available"):  score += 30; factors.append("Public exploit available (+30)")
    if v.get("in_wild"):            score += 40; factors.append("Actively exploited in wild (+40)")
    if ioc_mentions > 0:            score += 15; factors.append(f"IOC feed mentions: {ioc_mentions} (+15)")
    if news_mentions > 0:           score += 10; factors.append(f"News mentions: {news_mentions} (+10)")
    cvss = float(v.get("cvss_score") or 0)
    if cvss >= 9.0:  score += 15; factors.append(f"CVSS {cvss} critical (+15)")
    elif cvss >= 7.0: score += 8; factors.append(f"CVSS {cvss} high (+8)")
    score = min(score, 100)
    return {
        "cve_id":           cve_id,
        "exploitation_probability": score,
        "risk_level":       "CRITICAL" if score >= 80 else "HIGH" if score >= 60 else "MEDIUM" if score >= 30 else "LOW",
        "cvss_score":       cvss,
        "exploit_available":bool(v.get("exploit_available")),
        "in_wild":          bool(v.get("in_wild")),
        "ioc_mentions":     ioc_mentions,
        "news_mentions":    news_mentions,
        "scoring_factors":  factors,
        "recommendation":   "Patch immediately — exploitation imminent" if score >= 80 else "Patch within 7 days" if score >= 60 else "Patch in next cycle",
    }
