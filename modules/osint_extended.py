"""
V Hunt — OSINT Extended Module v3.1
Censys, Hunter.io, Wayback Machine, Social Media OSINT,
SpiderFoot-style auto-enrichment, Breach monitoring
"""
import requests, sqlite3, json, os, re, time
from datetime import datetime, timezone

DB      = "/opt/vhunt/data/vhunt.db"
TIMEOUT = 15

def get_db():
    conn = sqlite3.connect(DB, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn

def _now(): return datetime.now(timezone.utc).isoformat()
def _key(k): return os.getenv(k,"")

def safe_get(url, headers=None, params=None, timeout=TIMEOUT):
    try:
        h = {"User-Agent":"VHunt-CTI/3.1 (Security Research)"}
        if headers: h.update(headers)
        return requests.get(url, headers=h, params=params, timeout=timeout)
    except Exception:
        return None

# ── Censys Integration ─────────────────────────────────────────
def censys_search(query: str, index: str = "hosts") -> dict:
    """Censys certificate + host search (requires API key)."""
    api_id  = _key("CENSYS_API_ID")
    api_sec = _key("CENSYS_API_SECRET")
    if not api_id or not api_sec:
        # Use Censys free search URL
        encoded = requests.utils.quote(query)
        return {
            "query":       query,
            "note":        "Get free API key at censys.io",
            "search_url":  f"https://search.censys.io/search?resource={index}&q={encoded}",
            "api_docs":    "https://search.censys.io/api",
        }
    try:
        r = requests.get(
            f"https://search.censys.io/api/v2/{index}/search",
            auth=(api_id, api_sec),
            params={"q": query, "per_page": 25},
            timeout=TIMEOUT
        )
        if r.status_code == 200:
            data = r.json()
            return {
                "query":   query,
                "total":   data.get("result",{}).get("total",0),
                "results": data.get("result",{}).get("hits",[])[:25],
                "source":  "censys_api",
            }
        return {"query": query, "error": f"Censys returned {r.status_code}"}
    except Exception as e:
        return {"query": query, "error": str(e)}

def censys_host_lookup(ip: str) -> dict:
    """Lookup a specific IP in Censys."""
    api_id  = _key("CENSYS_API_ID")
    api_sec = _key("CENSYS_API_SECRET")
    if not api_id:
        return {"ip": ip, "censys_url": f"https://search.censys.io/hosts/{ip}", "note": "Set CENSYS_API_ID and CENSYS_API_SECRET for API access"}
    try:
        r = requests.get(f"https://search.censys.io/api/v2/hosts/{ip}",
                         auth=(api_id, api_sec), timeout=TIMEOUT)
        if r.status_code == 200:
            data = r.json().get("result",{})
            return {
                "ip":         ip,
                "autonomous_system": data.get("autonomous_system",{}),
                "services":   data.get("services",[])[:10],
                "location":   data.get("location",{}),
                "labels":     data.get("labels",[]),
                "last_updated": data.get("last_updated_at",""),
            }
        return {"ip": ip, "error": f"HTTP {r.status_code}"}
    except Exception as e:
        return {"ip": ip, "error": str(e)}

# ── Hunter.io Email Discovery ─────────────────────────────────
def hunter_domain_search(domain: str) -> dict:
    """Find email patterns for a domain via Hunter.io."""
    api_key = _key("HUNTER_API_KEY")
    if not api_key:
        return {
            "domain":   domain,
            "note":     "Get free key at hunter.io (25 free searches/month)",
            "manual_url": f"https://hunter.io/domain-search/{domain}",
        }
    try:
        r = requests.get(
            "https://api.hunter.io/v2/domain-search",
            params={"domain": domain, "api_key": api_key, "limit": 20},
            timeout=TIMEOUT
        )
        if r.status_code == 200:
            data = r.json().get("data",{})
            return {
                "domain":       domain,
                "pattern":      data.get("pattern",""),
                "emails":       data.get("emails",[])[:20],
                "organization": data.get("organization",""),
                "total":        data.get("meta",{}).get("total",0),
            }
        return {"domain": domain, "error": f"Hunter.io returned {r.status_code}"}
    except Exception as e:
        return {"domain": domain, "error": str(e)}

def hunter_email_verify(email: str) -> dict:
    """Verify an email address via Hunter.io."""
    api_key = _key("HUNTER_API_KEY")
    if not api_key:
        return {"email": email, "note": "Set HUNTER_API_KEY for verification"}
    try:
        r = requests.get("https://api.hunter.io/v2/email-verifier",
                         params={"email": email, "api_key": api_key}, timeout=TIMEOUT)
        if r.status_code == 200:
            data = r.json().get("data",{})
            return {
                "email":    email,
                "status":   data.get("status",""),
                "score":    data.get("score",0),
                "disposable": data.get("disposable",False),
                "webmail":  data.get("webmail",False),
                "mx_records": data.get("mx_records",False),
            }
        return {"email": email, "error": f"HTTP {r.status_code}"}
    except Exception as e:
        return {"email": email, "error": str(e)}

# ── Wayback Machine ────────────────────────────────────────────
def wayback_lookup(url: str, limit: int = 10) -> dict:
    """Get historical snapshots of a URL from Wayback Machine."""
    try:
        domain = url.replace("https://","").replace("http://","").split("/")[0]
        # CDX API for snapshot history
        r = safe_get(
            "http://web.archive.org/cdx/search/cdx",
            params={"url": url, "output": "json", "limit": limit,
                    "fl": "timestamp,statuscode,mimetype,length", "from": "20200101"}
        )
        if not r or r.status_code != 200:
            return {"url": url, "note": "Wayback Machine unavailable", "manual": f"https://web.archive.org/web/*/{url}"}
        data = r.json()
        if len(data) <= 1:
            return {"url": url, "snapshots": [], "total": 0}
        snapshots = []
        for row in data[1:]:
            ts   = row[0]
            year = ts[:4]; mo = ts[4:6]; day = ts[6:8]; hm = ts[8:14]
            snapshots.append({
                "timestamp":   f"{year}-{mo}-{day} {hm[:2]}:{hm[2:4]}",
                "archive_url": f"https://web.archive.org/web/{ts}/{url}",
                "status_code": row[1],
                "content_type":row[2],
                "size_bytes":  row[3],
            })
        # Check availability
        avail_r = safe_get(f"https://archive.org/wayback/available?url={url}")
        closest = {}
        if avail_r and avail_r.status_code == 200:
            avail = avail_r.json().get("archived_snapshots",{}).get("closest",{})
            closest = {"url": avail.get("url",""), "timestamp": avail.get("timestamp","")}
        return {
            "url":          url,
            "domain":       domain,
            "snapshots":    snapshots,
            "total":        len(snapshots),
            "closest":      closest,
            "manual_url":   f"https://web.archive.org/web/*/{url}",
        }
    except Exception as e:
        return {"url": url, "error": str(e)}

# ── Social Media OSINT ─────────────────────────────────────────
def social_media_osint(target: str, platforms: list = None) -> dict:
    """Multi-platform social media OSINT."""
    if not platforms:
        platforms = ["Twitter/X","LinkedIn","GitHub","Reddit","Telegram","Instagram","Facebook","Snapchat"]
    results = {"target": target, "platforms": {}, "threat_indicators": []}

    # GitHub (free API)
    if "GitHub" in platforms:
        r = safe_get(f"https://api.github.com/users/{target}")
        if r and r.status_code == 200:
            d = r.json()
            results["platforms"]["GitHub"] = {
                "found":       True,
                "profile_url": d.get("html_url",""),
                "name":        d.get("name",""),
                "bio":         d.get("bio",""),
                "repos":       d.get("public_repos",0),
                "followers":   d.get("followers",0),
                "created_at":  d.get("created_at",""),
                "location":    d.get("location",""),
            }
            # Check for suspicious repos
            repos_r = safe_get(f"https://api.github.com/users/{target}/repos?per_page=10")
            if repos_r and repos_r.status_code == 200:
                repos = repos_r.json()
                suspicious = [repo["name"] for repo in repos
                              if any(kw in repo.get("name","").lower()
                                     for kw in ["exploit","hack","payload","malware","rat","botnet","c2"])]
                if suspicious:
                    results["threat_indicators"].append(f"GitHub: suspicious repos: {suspicious}")
                    results["platforms"]["GitHub"]["suspicious_repos"] = suspicious

    # Reddit (free API)
    if "Reddit" in platforms:
        r = safe_get(f"https://www.reddit.com/user/{target}/about.json",
                     headers={"User-Agent":"VHunt-CTI/3.0"})
        if r and r.status_code == 200:
            d = r.json().get("data",{})
            results["platforms"]["Reddit"] = {
                "found":      True,
                "profile_url":f"https://reddit.com/u/{target}",
                "karma":      d.get("total_karma",0),
                "cake_day":   d.get("created",""),
                "is_employee":d.get("is_employee",False),
            }

    # HackerNews (free API)
    if "HackerNews" in platforms:
        r = safe_get(f"https://hacker-news.firebaseio.com/v0/user/{target}.json")
        if r and r.status_code == 200 and r.json():
            d = r.json()
            results["platforms"]["HackerNews"] = {
                "found":  True,
                "karma":  d.get("karma",0),
                "about":  d.get("about","")[:200],
            }

    # Manual search URLs for other platforms
    for platform in ["Twitter/X","LinkedIn","Instagram","Facebook","Snapchat","Telegram"]:
        if platform in platforms:
            urls = {
                "Twitter/X":  f"https://twitter.com/{target}",
                "LinkedIn":   f"https://linkedin.com/in/{target}",
                "Instagram":  f"https://instagram.com/{target}",
                "Facebook":   f"https://facebook.com/{target}",
                "Snapchat":   f"https://snapchat.com/add/{target}",
                "Telegram":   f"https://t.me/{target}",
            }
            if platform not in results["platforms"]:
                results["platforms"][platform] = {
                    "found":      "unknown",
                    "profile_url": urls.get(platform,""),
                    "note":       "Manual verification required",
                }

    results["found_count"] = sum(1 for p in results["platforms"].values() if p.get("found") is True)
    results["threat_level"] = "HIGH" if results["threat_indicators"] else "LOW"
    return results

# ── SpiderFoot Auto-OSINT ─────────────────────────────────────
def auto_osint_ioc(ioc_value: str, ioc_type: str) -> dict:
    """Automatic OSINT enrichment for any IOC — SpiderFoot style."""
    from modules.osint import ip_geolocation, shodan_internetdb, dns_lookup, whois_lookup
    from modules.osint import threatfox_lookup, cert_transparency

    result = {
        "ioc":     ioc_value,
        "type":    ioc_type,
        "modules": [],
        "data":    {},
        "risk_score": 0,
        "risk_factors": [],
    }

    # Run appropriate modules based on type
    if ioc_type == "ip":
        print(f"  [AutoOSINT] Geo lookup: {ioc_value}")
        result["data"]["geolocation"] = ip_geolocation(ioc_value)
        result["modules"].append("geolocation")
        time.sleep(0.5)

        print(f"  [AutoOSINT] Shodan: {ioc_value}")
        shodan_data = shodan_internetdb(ioc_value)
        result["data"]["shodan"] = shodan_data
        result["modules"].append("shodan")

        # Score based on Shodan data
        vulns = shodan_data.get("vulns",[])
        ports = shodan_data.get("ports",[])
        if vulns: result["risk_score"] += len(vulns) * 10; result["risk_factors"].append(f"{len(vulns)} known CVEs")
        if any(p in [22,23,3389,445] for p in ports): result["risk_score"] += 20; result["risk_factors"].append("Dangerous ports open")

        print(f"  [AutoOSINT] ThreatFox: {ioc_value}")
        tf = threatfox_lookup(ioc_value)
        result["data"]["threatfox"] = tf
        result["modules"].append("threatfox")
        if tf.get("found"): result["risk_score"] += 40; result["risk_factors"].append("Found in ThreatFox")

    elif ioc_type == "domain":
        print(f"  [AutoOSINT] WHOIS: {ioc_value}")
        whois = whois_lookup(ioc_value)
        result["data"]["whois"] = whois
        result["modules"].append("whois")
        if whois.get("is_new_domain"): result["risk_score"] += 25; result["risk_factors"].append("New domain <90 days")
        time.sleep(0.5)

        print(f"  [AutoOSINT] DNS: {ioc_value}")
        result["data"]["dns"] = dns_lookup(ioc_value)
        result["modules"].append("dns")
        time.sleep(0.5)

        print(f"  [AutoOSINT] Certs: {ioc_value}")
        result["data"]["certs"] = cert_transparency(ioc_value)
        result["modules"].append("cert_transparency")
        time.sleep(0.5)

        print(f"  [AutoOSINT] ThreatFox: {ioc_value}")
        tf = threatfox_lookup(ioc_value)
        result["data"]["threatfox"] = tf
        result["modules"].append("threatfox")
        if tf.get("found"): result["risk_score"] += 40; result["risk_factors"].append("In ThreatFox")

        print(f"  [AutoOSINT] Wayback: {ioc_value}")
        result["data"]["wayback"] = wayback_lookup(f"https://{ioc_value}", limit=5)
        result["modules"].append("wayback")

    # Cap score
    result["risk_score"]  = min(result["risk_score"], 100)
    result["risk_level"]  = "CRITICAL" if result["risk_score"]>=80 else "HIGH" if result["risk_score"]>=50 else "MEDIUM" if result["risk_score"]>=25 else "LOW"
    result["enriched_at"] = _now()
    result["modules_run"] = len(result["modules"])

    # Save to DB
    try:
        conn = get_db(); c = conn.cursor()
        c.execute("""INSERT OR REPLACE INTO osint_auto_results
            (ioc_value,ioc_type,modules_run,results,risk_score,created_at)
            VALUES (?,?,?,?,?,?)""",
            (ioc_value, ioc_type, json.dumps(result["modules"]),
             json.dumps(result["data"]), result["risk_score"], _now()))
        conn.commit(); conn.close()
    except Exception: pass

    return result

# ── Breach Monitoring ──────────────────────────────────────────
def check_breaches(query: str, query_type: str = "email") -> dict:
    """
    Multi-source breach checking:
    - HaveIBeenPwned (free + paid)
    - DeHashed (paid)
    - Manual search URLs for BreachDirectory, IntelX, LeakCheck
    """
    results = {"query": query, "type": query_type, "sources": {}, "total_breaches": 0}
    encoded = requests.utils.quote(query)

    # HIBP (free for domains, paid for emails)
    hibp_key = _key("HIBP_API_KEY")
    if query_type == "email" and hibp_key:
        try:
            r = safe_get(
                f"https://haveibeenpwned.com/api/v3/breachedaccount/{encoded}",
                headers={"hibp-api-key": hibp_key}
            )
            if r and r.status_code == 200:
                breaches = r.json()
                results["sources"]["HIBP"] = {
                    "found":   True,
                    "count":   len(breaches),
                    "breaches":[{"name":b["Name"],"date":b.get("BreachDate",""),"records":b.get("PwnCount",0)} for b in breaches[:10]]
                }
                results["total_breaches"] += len(breaches)
            elif r and r.status_code == 404:
                results["sources"]["HIBP"] = {"found": False}
        except Exception as e:
            results["sources"]["HIBP"] = {"error": str(e)}

    # Manual search URLs for other sources
    results["manual_search_urls"] = {
        "BreachDirectory":  f"https://breachdirectory.org/check?email={encoded}",
        "IntelligenceX":    f"https://intelx.io/?s={encoded}",
        "LeakCheck":        f"https://leakcheck.io/check?query={encoded}",
        "Snusbase":         f"https://snusbase.com/search?email={encoded}",
        "HaveIBeenPwned":   f"https://haveibeenpwned.com/account/{encoded}",
        "DeHashed":         f"https://dehashed.com/search?query={encoded}",
        "Firefox Monitor":  f"https://monitor.firefox.com/",
    }

    # Save results
    try:
        conn = get_db(); c = conn.cursor()
        for source, data in results["sources"].items():
            if data.get("found"):
                c.execute("""INSERT INTO breach_results
                    (query,source,breach_name,records,data_types,raw,created_at)
                    VALUES (?,?,?,?,?,?,?)""",
                    (query, source, str(data.get("count",0)) + " breaches",
                     data.get("count",0), "[]", json.dumps(data), _now()))
        conn.commit(); conn.close()
    except Exception: pass

    results["risk_level"] = "CRITICAL" if results["total_breaches"] > 5 else "HIGH" if results["total_breaches"] > 0 else "LOW"
    return results

def get_breach_history() -> list:
    conn = get_db(); c = conn.cursor()
    rows = [dict(r) for r in c.execute("SELECT * FROM breach_results ORDER BY created_at DESC LIMIT 50").fetchall()]
    conn.close()
    return rows

# ── VERIS Framework ────────────────────────────────────────────
def apply_veris(incident_description: str) -> dict:
    """Apply VERIS (Vocabulary for Event Recording and Incident Sharing) framework."""
    from modules.ai_provider import call_ai
    import re
    prompt = f"""Apply the VERIS framework to this incident: {incident_description}

VERIS has 4 main axes: Actor, Action, Asset, Attribute

Return JSON:
{{"incident":"{incident_description}","veris":
  {{"actor":{{"variety":["External|Internal|Partner"],"motive":["Financial|Espionage|Ideology|Convenience"],"country":[""]}},"action":{{"category":["Malware|Hacking|Social|Misuse|Physical|Error|Environmental"],"variety":["Ransomware|Phishing|etc"],"vector":["Email|Web|Direct install|etc"]}},"asset":{{"category":["Server|User Dev|Network|Data|etc"],"variety":["Database|Web app|etc"]}},"attribute":{{"confidentiality":{{"data_disclosure":true}},"integrity":{{"alter_behavior":false}},"availability":{{"loss":true}}}}}},
  "dbir_industry_mapping":"Finance|Healthcare|etc",
  "cis_controls_applicable":["CIS 1","CIS 2"],
  "lessons_learned":["lesson1"],
  "reporter":"V Hunt CTI Platform",
  "incident_summary":"2 sentence summary"}}"""
    try:
        raw = call_ai(prompt, max_tokens=1500, task="correlate")
        m   = re.search(r'\{.*\}', raw, re.DOTALL)
        return json.loads(m.group()) if m else {"raw": raw}
    except Exception as e:
        return {"error": str(e)}

# ── CAPEC Attack Pattern Lookup ────────────────────────────────
def lookup_capec(technique: str) -> dict:
    """Map a technique to CAPEC attack patterns."""
    from modules.ai_provider import call_ai
    import re
    prompt = f"""Map this attack technique to CAPEC (Common Attack Pattern Enumeration and Classification): {technique}

Return JSON:
{{"technique":"{technique}","capec_patterns":[{{"id":"CAPEC-66","name":"SQL Injection","description":"Attacker uses SQL injection to...","severity":"HIGH","likelihood":"Medium","prerequisites":["Web application with database"],"mitigations":["Input validation","Parameterized queries"],"related_cwes":["CWE-89"]}}],"attack_taxonomy":{{"mitre_technique":"T1190","kill_chain_phase":"Exploitation","d3fend_countermeasures":["D3-NF"]}}}}"""
    try:
        raw = call_ai(prompt, max_tokens=1000, task="correlate")
        m   = re.search(r'\{.*\}', raw, re.DOTALL)
        return json.loads(m.group()) if m else {"raw": raw}
    except Exception as e:
        return {"error": str(e)}
