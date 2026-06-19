"""
V Hunt — IOC Enrichment Engine v3.0
Providers: VirusTotal, Shodan, GreyNoise, URLScan.io
Triage: AI-powered verdict
"""
import requests, sqlite3, json, os, time
from datetime import datetime, timezone

DB = "/opt/vhunt/data/vhunt.db"
TIMEOUT = 15

def get_db():
    conn = sqlite3.connect(DB, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn

def _now(): return datetime.now(timezone.utc).isoformat()
def _key(name): return os.getenv(name, "")

def virustotal_lookup(ioc: str, ioc_type: str) -> dict:
    """VirusTotal v3 API lookup."""
    api_key = _key("VIRUSTOTAL_API_KEY")
    if not api_key:
        return {"error": "VIRUSTOTAL_API_KEY not configured", "provider": "virustotal"}
    headers = {"x-apikey": api_key}
    type_map = {"ip": "ip_addresses", "domain": "domains", "url": "urls", "hash": "files"}
    vt_type  = type_map.get(ioc_type, "domains")
    try:
        if ioc_type == "url":
            import base64
            url_id = base64.urlsafe_b64encode(ioc.encode()).decode().rstrip("=")
            url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
        elif ioc_type == "hash":
            url = f"https://www.virustotal.com/api/v3/files/{ioc}"
        else:
            url = f"https://www.virustotal.com/api/v3/{vt_type}/{ioc}"
        r = requests.get(url, headers=headers, timeout=TIMEOUT)
        if r.status_code == 200:
            d = r.json().get("data", {}).get("attributes", {})
            stats = d.get("last_analysis_stats", {})
            return {
                "provider":    "virustotal",
                "malicious":   stats.get("malicious", 0),
                "suspicious":  stats.get("suspicious", 0),
                "harmless":    stats.get("harmless", 0),
                "undetected":  stats.get("undetected", 0),
                "total":       sum(stats.values()),
                "reputation":  d.get("reputation", 0),
                "tags":        d.get("tags", [])[:5],
                "vt_link":     f"https://www.virustotal.com/gui/{vt_type}/{ioc}",
            }
        return {"error": f"VT returned {r.status_code}", "provider": "virustotal"}
    except Exception as e:
        return {"error": str(e), "provider": "virustotal"}

def shodan_lookup(ip: str) -> dict:
    """Shodan full IP lookup."""
    api_key = _key("SHODAN_API_KEY")
    if not api_key:
        # Fallback to InternetDB (free)
        try:
            r = requests.get(f"https://internetdb.shodan.io/{ip}", timeout=TIMEOUT)
            if r.status_code == 200:
                d = r.json()
                return {"provider": "shodan_internetdb", "ports": d.get("ports",[]),
                        "vulns": d.get("vulns",[]), "tags": d.get("tags",[]),
                        "hostnames": d.get("hostnames",[])}
        except Exception as e:
            return {"error": str(e), "provider": "shodan"}
        return {"error": "SHODAN_API_KEY not configured", "provider": "shodan"}
    try:
        r = requests.get(f"https://api.shodan.io/shodan/host/{ip}?key={api_key}", timeout=TIMEOUT)
        if r.status_code == 200:
            d = r.json()
            return {
                "provider":   "shodan_full",
                "ip":         ip,
                "org":        d.get("org",""),
                "isp":        d.get("isp",""),
                "os":         d.get("os",""),
                "ports":      d.get("ports",[]),
                "vulns":      list(d.get("vulns",{}).keys())[:10],
                "hostnames":  d.get("hostnames",[]),
                "tags":       d.get("tags",[]),
                "country":    d.get("country_name",""),
                "asn":        d.get("asn",""),
                "last_update":d.get("last_update",""),
                "data":       [{"port":s.get("port"),"product":s.get("product",""),
                                "version":s.get("version","")} for s in d.get("data",[])[:10]],
            }
        return {"error": f"Shodan {r.status_code}", "provider": "shodan"}
    except Exception as e:
        return {"error": str(e), "provider": "shodan"}

def greynoise_lookup(ip: str) -> dict:
    """GreyNoise IP classification (free community API)."""
    try:
        r = requests.get(f"https://api.greynoise.io/v3/community/{ip}",
                         headers={"key": _key("GREYNOISE_API_KEY") or ""},
                         timeout=TIMEOUT)
        if r.status_code == 200:
            d = r.json()
            return {
                "provider":  "greynoise",
                "noise":     d.get("noise", False),
                "riot":      d.get("riot", False),
                "classification": d.get("classification","unknown"),
                "name":      d.get("name",""),
                "link":      d.get("link",""),
                "message":   d.get("message",""),
            }
        if r.status_code == 404:
            return {"provider":"greynoise","noise":False,"riot":False,
                    "classification":"unknown","message":"Not seen in GreyNoise"}
        return {"error": f"GreyNoise {r.status_code}", "provider": "greynoise"}
    except Exception as e:
        return {"error": str(e), "provider": "greynoise"}

def urlscan_lookup(url: str) -> dict:
    """URLScan.io — submit and retrieve scan."""
    api_key = _key("URLSCAN_API_KEY")
    try:
        # Search for existing scan first
        r = requests.get(
            f"https://urlscan.io/api/v1/search/?q=page.url:{requests.utils.quote(url)}&size=1",
            headers={"API-Key": api_key} if api_key else {},
            timeout=TIMEOUT)
        if r.status_code == 200:
            hits = r.json().get("results", [])
            if hits:
                hit = hits[0]
                return {
                    "provider":    "urlscan",
                    "uuid":        hit.get("task",{}).get("uuid",""),
                    "screenshot":  hit.get("screenshot",""),
                    "url":         hit.get("page",{}).get("url",""),
                    "domain":      hit.get("page",{}).get("domain",""),
                    "ip":          hit.get("page",{}).get("ip",""),
                    "country":     hit.get("page",{}).get("country",""),
                    "malicious":   hit.get("verdicts",{}).get("overall",{}).get("malicious",False),
                    "score":       hit.get("verdicts",{}).get("overall",{}).get("score",0),
                    "tags":        hit.get("verdicts",{}).get("overall",{}).get("tags",[]),
                    "report_url":  f"https://urlscan.io/result/{hit.get('task',{}).get('uuid','')}",
                }
        # Submit new scan if API key available
        if api_key:
            rs = requests.post("https://urlscan.io/api/v1/scan/",
                headers={"API-Key": api_key, "Content-Type": "application/json"},
                json={"url": url, "visibility": "private"},
                timeout=TIMEOUT)
            if rs.status_code in (200, 201):
                uuid = rs.json().get("uuid","")
                return {"provider":"urlscan","submitted":True,"uuid":uuid,
                        "report_url":f"https://urlscan.io/result/{uuid}",
                        "note":"Scan submitted, check report in ~30s"}
        return {"provider":"urlscan","error":"No existing scan found"}
    except Exception as e:
        return {"error": str(e), "provider": "urlscan"}

def ai_triage_ioc(ioc_value: str, ioc_type: str, enrichments: dict) -> dict:
    """AI-powered IOC triage — classify severity and verdict."""
    try:
        from modules.ai_provider import call_ai
        prompt = f"""You are a senior threat analyst. Triage this IOC based on enrichment data.

IOC: {ioc_value}
Type: {ioc_type}
VirusTotal: {json.dumps(enrichments.get('virustotal',{}))[:300]}
GreyNoise: {json.dumps(enrichments.get('greynoise',{}))[:200]}
Shodan: ports={enrichments.get('shodan',{}).get('ports',[])} vulns={enrichments.get('shodan',{}).get('vulns',[])}

Return ONLY JSON:
{{"verdict":"MALICIOUS|SUSPICIOUS|BENIGN|UNKNOWN","confidence":0-100,"severity":"CRITICAL|HIGH|MEDIUM|LOW","threat_type":"C2|Phishing|Malware|Scanner|Benign|Unknown","recommended_action":"Block|Monitor|Whitelist|Investigate","reasoning":"1 sentence"}}"""
        raw = call_ai(prompt, max_tokens=300, task="correlate")
        import re
        m = re.search(r'\{.*\}', raw, re.DOTALL)
        if m: return json.loads(m.group())
        return {"verdict":"UNKNOWN","confidence":0,"severity":"MEDIUM","reasoning":"AI parse error"}
    except Exception as e:
        return {"verdict":"UNKNOWN","confidence":0,"severity":"MEDIUM","reasoning":str(e)}

def enrich_ioc(ioc_value: str, ioc_type: str, use_ai: bool = True) -> dict:
    """Full IOC enrichment pipeline."""
    result = {"ioc": ioc_value, "type": ioc_type, "enriched_at": _now()}
    # VirusTotal
    result["virustotal"] = virustotal_lookup(ioc_value, ioc_type)
    time.sleep(0.5)
    # Shodan (IPs only)
    if ioc_type == "ip":
        result["shodan"]    = shodan_lookup(ioc_value)
        result["greynoise"] = greynoise_lookup(ioc_value)
    # URLScan (URLs/domains)
    if ioc_type in ("url","domain"):
        result["urlscan"] = urlscan_lookup(ioc_value)
    # AI triage
    if use_ai:
        result["ai_verdict"] = ai_triage_ioc(ioc_value, ioc_type, result)
    # Cache to DB
    _cache_enrichment(ioc_value, ioc_type, result)
    return result

def _cache_enrichment(ioc_value, ioc_type, data):
    try:
        conn = get_db(); c = conn.cursor()
        c.execute("""INSERT INTO ioc_enrichments
            (ioc_value, ioc_type, virustotal, shodan, greynoise, urlscan,
             ai_verdict, risk_score, enriched_at)
            VALUES (?,?,?,?,?,?,?,?,?)
            ON CONFLICT(ioc_value) DO UPDATE SET
                virustotal=excluded.virustotal, shodan=excluded.shodan,
                greynoise=excluded.greynoise, urlscan=excluded.urlscan,
                ai_verdict=excluded.ai_verdict, enriched_at=excluded.enriched_at""",
            (ioc_value, ioc_type,
             json.dumps(data.get("virustotal",{})),
             json.dumps(data.get("shodan",{})),
             json.dumps(data.get("greynoise",{})),
             json.dumps(data.get("urlscan",{})),
             json.dumps(data.get("ai_verdict",{})),
             data.get("ai_verdict",{}).get("confidence",0),
             _now()))
        conn.commit(); conn.close()
    except Exception: pass

def get_cached_enrichment(ioc_value: str) -> dict:
    try:
        conn = get_db(); c = conn.cursor()
        row = c.execute("SELECT * FROM ioc_enrichments WHERE ioc_value=?", (ioc_value,)).fetchone()
        conn.close()
        if row:
            d = dict(row)
            for field in ["virustotal","shodan","greynoise","urlscan","ai_verdict"]:
                try: d[field] = json.loads(d.get(field,"{}") or "{}")
                except: d[field] = {}
            return d
        return {}
    except Exception:
        return {}
