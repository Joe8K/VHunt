"""
V Hunt — OSINT Intelligence Module v2.0
FIXED: Ransomware feed now uses ransomware.live + ransomwatch fallback
NEW: CVE enrichment, certificate transparency, threat actor OSINT,
     passive DNS, malware hash lookup, typosquat detection,
     phishing kit detection, ASN threat scoring
"""
import json, re, time, requests, socket
from datetime import datetime
from typing import Dict, List, Optional

HEADERS  = {"User-Agent": "VHunt-CTI/2.0 (Security Research)"}
TIMEOUT  = 12
TIMEOUT_LONG = 20

def safe_get(url, params=None, headers=None, timeout=TIMEOUT, json_body=None):
    try:
        h = {**HEADERS, **(headers or {})}
        if json_body is not None:
            r = requests.post(url, json=json_body, headers=h, timeout=timeout)
        else:
            r = requests.get(url, params=params, headers=h, timeout=timeout)
        return r
    except Exception:
        return None

def safe_post(url, data=None, headers=None, timeout=TIMEOUT):
    try:
        h = {**HEADERS, **(headers or {})}
        r = requests.post(url, json=data, headers=h, timeout=timeout)
        return r
    except Exception:
        return None

# ═══════════════════════════════════════════════════════════════
# LAYER 1 — SEARCHER
# ═══════════════════════════════════════════════════════════════

def whois_lookup(domain: str) -> Dict:
    """WHOIS lookup via HackerTarget (free)."""
    r = safe_get(f"https://api.hackertarget.com/whois/?q={domain}")
    if not r or r.status_code != 200:
        return {"error": "WHOIS lookup failed", "domain": domain}
    text   = r.text
    result = {"raw": text, "domain": domain}
    for line in text.splitlines():
        ll = line.lower()
        if "creation date" in ll or "created:" in ll:
            result["created"] = line.split(":", 1)[-1].strip()
        elif "expiry date" in ll or "expiration" in ll:
            result["expires"] = line.split(":", 1)[-1].strip()
        elif "registrar:" in ll:
            result["registrar"] = line.split(":", 1)[-1].strip()
        elif "registrant" in ll and "email" in ll:
            result["registrant_email"] = line.split(":", 1)[-1].strip()
        elif "name server" in ll or "nserver:" in ll:
            result.setdefault("nameservers", []).append(line.split(":", 1)[-1].strip())
    if "created" in result:
        try:
            age_days = (datetime.now() - datetime.strptime(result["created"][:10], "%Y-%m-%d")).days
            result["age_days"]     = age_days
            result["is_new_domain"] = age_days < 90
        except Exception:
            pass
    return result

def subdomain_enum(domain: str) -> Dict:
    """Subdomain enumeration via HackerTarget + crt.sh."""
    subdomains = []
    # HackerTarget
    r = safe_get(f"https://api.hackertarget.com/hostsearch/?q={domain}")
    if r and r.status_code == 200:
        for line in r.text.splitlines():
            if "," in line:
                parts = line.split(",")
                subdomains.append({"subdomain": parts[0].strip(), "ip": parts[1].strip() if len(parts) > 1 else "", "source": "hackertarget"})
    # crt.sh certificate transparency
    crt = safe_get(f"https://crt.sh/?q=%.{domain}&output=json", timeout=TIMEOUT_LONG)
    if crt and crt.status_code == 200:
        try:
            for entry in crt.json()[:50]:
                name = entry.get("name_value","").strip()
                for sub in name.split("\n"):
                    sub = sub.strip().lstrip("*.")
                    if sub and sub != domain and sub not in [s["subdomain"] for s in subdomains]:
                        subdomains.append({"subdomain": sub, "ip": "", "source": "crt.sh"})
        except Exception:
            pass
    return {"domain": domain, "subdomains": subdomains[:100], "count": len(subdomains)}

def breach_check(email: str, api_key: str = "") -> Dict:
    """Check email against HaveIBeenPwned."""
    if not api_key:
        return {"error": "HIBP API key required. Get free key at haveibeenpwned.com/API/Key", "email": email}
    headers = {"hibp-api-key": api_key, "User-Agent": "VHunt-CTI"}
    r = safe_get(f"https://haveibeenpwned.com/api/v3/breachedaccount/{email}", headers=headers)
    if not r:
        return {"error": "HIBP request failed"}
    if r.status_code == 404:
        return {"email": email, "breached": False, "breaches": []}
    if r.status_code == 401:
        return {"error": "Invalid HIBP API key"}
    if r.status_code == 200:
        breaches = r.json()
        return {
            "email": email, "breached": True,
            "breach_count": len(breaches),
            "breaches": [{"name": b["Name"], "date": b.get("BreachDate",""), "data_classes": b.get("DataClasses",[])} for b in breaches[:10]]
        }
    return {"error": f"HIBP returned {r.status_code}"}

def username_search(username: str) -> Dict:
    """Search username across platforms."""
    results = {"username": username, "found": [], "not_found": []}
    checks = {
        "GitHub":      f"https://api.github.com/users/{username}",
        "HackerNews":  f"https://hacker-news.firebaseio.com/v0/user/{username}.json",
    }
    for platform, url in checks.items():
        r = safe_get(url)
        if r and r.status_code == 200:
            data = r.json()
            if data:
                results["found"].append({
                    "platform": platform, "url": url,
                    "data": {k: v for k, v in (data.items() if isinstance(data, dict) else {}).items()
                             if k in ("login","name","bio","public_repos","followers","created_at","about","karma")}
                })
        else:
            results["not_found"].append(platform)
    results["found_count"] = len(results["found"])
    return results

def google_dork(query: str, site: str = "", filetype: str = "") -> Dict:
    """Build Google dork query."""
    dork = query
    if site:     dork = f"site:{site} {dork}"
    if filetype: dork = f"filetype:{filetype} {dork}"
    encoded = requests.utils.quote(dork)
    return {
        "dork":       dork,
        "google_url": f"https://www.google.com/search?q={encoded}",
        "bing_url":   f"https://www.bing.com/search?q={encoded}",
        "note":       "Open URL in browser"
    }

# ═══════════════════════════════════════════════════════════════
# LAYER 2 — ANALYST
# ═══════════════════════════════════════════════════════════════

def ip_geolocation(ip: str) -> Dict:
    """IP geolocation via ip-api (free)."""
    r = safe_get(f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,region,regionName,city,zip,lat,lon,timezone,isp,org,as,asname,reverse,mobile,proxy,hosting,query")
    if not r or r.status_code != 200:
        return {"error": "Geolocation failed", "ip": ip}
    data = r.json()
    if data.get("status") == "fail":
        return {"error": data.get("message","Failed"), "ip": ip}
    return {
        "ip": ip,
        "country": data.get("country",""), "country_code": data.get("countryCode",""),
        "city": data.get("city",""), "region": data.get("regionName",""),
        "isp": data.get("isp",""), "org": data.get("org",""),
        "asn": data.get("as",""), "is_proxy": data.get("proxy", False),
        "is_hosting": data.get("hosting", False),
        "lat": data.get("lat"), "lon": data.get("lon"),
        "timezone": data.get("timezone",""),
    }

def shodan_internetdb(ip: str) -> Dict:
    """Shodan InternetDB — free, no key."""
    r = safe_get(f"https://internetdb.shodan.io/{ip}")
    if not r:
        return {"error": "Shodan InternetDB unreachable", "ip": ip}
    if r.status_code == 404:
        return {"ip": ip, "ports": [], "vulns": [], "tags": [], "hostnames": []}
    if r.status_code != 200:
        return {"error": f"Shodan returned {r.status_code}", "ip": ip}
    data = r.json()
    return {
        "ip": ip,
        "ports":     data.get("ports", []),
        "vulns":     data.get("vulns", []),
        "tags":      data.get("tags", []),
        "hostnames": data.get("hostnames", []),
        "cpes":      data.get("cpes", []),
    }

def reverse_ip(ip: str) -> Dict:
    """Reverse IP lookup via HackerTarget."""
    r = safe_get(f"https://api.hackertarget.com/reverseiplookup/?q={ip}")
    if not r or r.status_code != 200:
        return {"error": "Reverse IP failed", "ip": ip}
    domains = [d.strip() for d in r.text.splitlines() if d.strip() and not d.startswith("#")]
    return {"ip": ip, "domains": domains, "count": len(domains)}

def dns_lookup(domain: str) -> Dict:
    """DNS lookup via HackerTarget."""
    r = safe_get(f"https://api.hackertarget.com/dnslookup/?q={domain}")
    if not r or r.status_code != 200:
        return {"error": "DNS lookup failed"}
    records = {}
    for line in r.text.splitlines():
        if line.strip():
            parts = line.split()
            if len(parts) >= 4:
                rtype = parts[3]
                records.setdefault(rtype, []).append(" ".join(parts[4:]))
    return {"domain": domain, "records": records}

def passive_dns(domain: str) -> Dict:
    """Passive DNS via SecurityTrails-compatible free endpoints."""
    results = {"domain": domain, "records": [], "sources": []}
    # HackerTarget DNS
    r = safe_get(f"https://api.hackertarget.com/dnslookup/?q={domain}")
    if r and r.status_code == 200:
        results["records"].append({"source": "hackertarget", "data": r.text[:500]})
        results["sources"].append("hackertarget")
    # Google DNS over HTTPS
    for rtype in ["A", "MX", "NS", "TXT"]:
        r2 = safe_get(f"https://dns.google/resolve?name={domain}&type={rtype}")
        if r2 and r2.status_code == 200:
            try:
                data = r2.json()
                answers = data.get("Answer", [])
                if answers:
                    results["records"].append({
                        "source": "google_doh",
                        "type":   rtype,
                        "data":   [a.get("data","") for a in answers]
                    })
            except Exception:
                pass
    results["sources"].append("google_doh")
    return results

def ip_links(ip: str) -> Dict:
    """Get all links for an IP via HackerTarget."""
    r = safe_get(f"https://api.hackertarget.com/pagelinks/?q=http://{ip}")
    if not r or r.status_code != 200:
        return {"error": "Link lookup failed", "ip": ip}
    links = [l.strip() for l in r.text.splitlines() if l.strip().startswith("http")]
    return {"ip": ip, "links": links[:200], "count": len(links)}

def asn_lookup(asn_or_ip: str) -> Dict:
    """ASN/BGP lookup via ipinfo."""
    r = safe_get(f"https://ipinfo.io/{asn_or_ip}/json")
    if not r or r.status_code != 200:
        return {"error": "ASN lookup failed"}
    data = r.json()
    return {
        "query":    asn_or_ip,
        "ip":       data.get("ip",""),
        "org":      data.get("org",""),
        "asn":      data.get("org","").split()[0] if data.get("org") else "",
        "country":  data.get("country",""),
        "city":     data.get("city",""),
        "region":   data.get("region",""),
        "hostname": data.get("hostname",""),
    }

# ── NEW: ASN Threat Scoring ───────────────────────────────────────────────────
def asn_threat_score(ip: str) -> Dict:
    """Score an IP's ASN for threat reputation using AbuseIPDB + Shodan."""
    score = 0
    reasons = []
    geo   = ip_geolocation(ip)
    shodan = shodan_internetdb(ip)
    # High-risk country ASNs
    high_risk_countries = {"RU", "CN", "KP", "IR", "BY", "SY"}
    if geo.get("country_code","") in high_risk_countries:
        score += 20
        reasons.append(f"High-risk country: {geo.get('country','')}")
    # Proxy/VPN/Hosting
    if geo.get("is_proxy"):
        score += 15
        reasons.append("IP flagged as proxy/VPN")
    if geo.get("is_hosting"):
        score += 10
        reasons.append("Hosting/datacenter IP")
    # Open ports = attack surface
    ports = shodan.get("ports", [])
    dangerous_ports = {22, 23, 3389, 445, 6379, 9200, 27017, 2375}
    risky = [p for p in ports if p in dangerous_ports]
    if risky:
        score += len(risky) * 5
        reasons.append(f"Dangerous ports open: {risky}")
    # Known vulns
    vulns = shodan.get("vulns", [])
    if vulns:
        score += len(vulns) * 8
        reasons.append(f"Known CVEs: {vulns[:3]}")
    # Tags
    tags = shodan.get("tags", [])
    bad_tags = ["malware", "botnet", "scanner", "tor-exit", "cdn"]
    for tag in tags:
        if any(b in tag.lower() for b in bad_tags):
            score += 15
            reasons.append(f"Shodan tag: {tag}")
    score = min(score, 100)
    level = "CRITICAL" if score >= 70 else "HIGH" if score >= 50 else "MEDIUM" if score >= 25 else "LOW"
    return {
        "ip":          ip,
        "threat_score": score,
        "threat_level": level,
        "reasons":      reasons,
        "geo":          geo,
        "shodan":       shodan,
    }

# ═══════════════════════════════════════════════════════════════
# LAYER 3 — INVESTIGATOR
# ═══════════════════════════════════════════════════════════════

# ── FIXED: Ransomware feed ────────────────────────────────────────────────────
def ransomware_groups() -> Dict:
    """
    Get active ransomware groups — tries multiple sources with fallback.
    Primary:  ransomware.live/groups
    Fallback: ransomwatch GitHub
    Fallback: local DB
    """
    # Source 1: ransomware.live
    r = safe_get("https://api.ransomware.live/groups", timeout=TIMEOUT_LONG)
    if r and r.status_code == 200:
        try:
            groups = r.json()
            if isinstance(groups, list) and len(groups) > 0:
                return {
                    "total_groups": len(groups),
                    "source": "ransomware.live",
                    "groups": [
                        {
                            "name":        g.get("name",""),
                            "description": g.get("description","")[:200] if g.get("description") else "",
                            "locations":   g.get("locations",[]),
                            "meta":        g.get("meta",{}),
                        }
                        for g in groups[:100]
                    ],
                }
        except Exception:
            pass

    # Source 2: ransomwatch GitHub
    r2 = safe_get("https://raw.githubusercontent.com/joshhighet/ransomwatch/main/groups.json", timeout=TIMEOUT_LONG)
    if r2 and r2.status_code == 200:
        try:
            groups = r2.json()
            return {
                "total_groups": len(groups),
                "source": "ransomwatch",
                "groups": [
                    {
                        "name":      g.get("name",""),
                        "locations": g.get("locations",[]),
                        "meta":      g.get("meta",{}),
                    }
                    for g in groups[:100]
                ],
            }
        except Exception:
            pass

    # Source 3: local DB fallback
    try:
        import sqlite3
        db  = sqlite3.connect("/opt/vhunt/data/vhunt.db")
        cur = db.cursor()
        cur.execute("""SELECT group_name, COUNT(*) as cnt
                       FROM dw_ransomware_victims GROUP BY group_name ORDER BY cnt DESC LIMIT 50""")
        rows = cur.fetchall()
        db.close()
        return {
            "total_groups": len(rows),
            "source":       "local_db",
            "groups":       [{"name": r[0], "victim_count": r[1]} for r in rows],
        }
    except Exception as e:
        return {"error": f"All ransomware group sources failed: {e}", "groups": []}

def ransomware_recent_victims() -> Dict:
    """
    Get recent ransomware victims — multiple sources with fallback.
    Primary:  ransomware.live/recentvictims
    Fallback: ransomware.live/victims (paginated)
    Fallback: ransomwatch posts.json
    Fallback: local DB
    """
    # Source 1: ransomware.live recent
    r = safe_get("https://api.ransomware.live/recentvictims", timeout=TIMEOUT_LONG)
    if r and r.status_code == 200:
        try:
            victims = r.json()
            if isinstance(victims, list) and len(victims) > 0:
                return {
                    "total":   len(victims),
                    "source":  "ransomware.live",
                    "recent":  [
                        {
                            "group":       v.get("group","") or v.get("gang_name",""),
                            "victim":      v.get("post_title","") or v.get("victim",""),
                            "country":     v.get("country",""),
                            "sector":      v.get("domain",""),
                            "published":   v.get("published","") or v.get("date",""),
                            "description": (v.get("description","") or "")[:200],
                        }
                        for v in victims[:30]
                    ],
                }
        except Exception:
            pass

    # Source 2: ransomwatch posts.json
    r2 = safe_get("https://raw.githubusercontent.com/joshhighet/ransomwatch/main/posts.json", timeout=TIMEOUT_LONG)
    if r2 and r2.status_code == 200:
        try:
            posts = r2.json()
            # Sort by discovered date desc
            posts_sorted = sorted(posts, key=lambda x: x.get("discovered",""), reverse=True)
            return {
                "total":  len(posts),
                "source": "ransomwatch",
                "recent": [
                    {
                        "group":     p.get("group_name",""),
                        "victim":    p.get("post_title",""),
                        "published": p.get("discovered",""),
                        "url":       p.get("post_url",""),
                    }
                    for p in posts_sorted[:30]
                ],
            }
        except Exception:
            pass

    # Source 3: local DB
    try:
        import sqlite3
        db  = sqlite3.connect("/opt/vhunt/data/vhunt.db")
        db.row_factory = sqlite3.Row
        cur = db.cursor()
        cur.execute("""SELECT group_name, victim_name, victim_sector,
                              victim_country, published_at, description
                       FROM dw_ransomware_victims
                       ORDER BY created_at DESC LIMIT 30""")
        rows = [dict(r) for r in cur.fetchall()]
        total_q = cur.execute("SELECT COUNT(*) FROM dw_ransomware_victims").fetchone()[0]
        db.close()
        return {
            "total":  total_q,
            "source": "local_db",
            "recent": rows,
        }
    except Exception as e:
        return {"error": f"All victim sources failed: {e}", "recent": []}

def ransomware_stats() -> Dict:
    """Get ransomware statistics from local DB."""
    try:
        import sqlite3
        db  = sqlite3.connect("/opt/vhunt/data/vhunt.db")
        db.row_factory = sqlite3.Row
        cur = db.cursor()
        total   = cur.execute("SELECT COUNT(*) FROM dw_ransomware_victims").fetchone()[0]
        by_group = cur.execute("""SELECT group_name, COUNT(*) as cnt
                                   FROM dw_ransomware_victims GROUP BY group_name
                                   ORDER BY cnt DESC LIMIT 15""").fetchall()
        by_sector = cur.execute("""SELECT victim_sector, COUNT(*) as cnt
                                    FROM dw_ransomware_victims
                                    WHERE victim_sector IS NOT NULL AND victim_sector != ''
                                    GROUP BY victim_sector ORDER BY cnt DESC LIMIT 10""").fetchall()
        by_country = cur.execute("""SELECT victim_country, COUNT(*) as cnt
                                     FROM dw_ransomware_victims
                                     WHERE victim_country IS NOT NULL AND victim_country != ''
                                     GROUP BY victim_country ORDER BY cnt DESC LIMIT 10""").fetchall()
        recent_30d = cur.execute("""SELECT COUNT(*) FROM dw_ransomware_victims
                                     WHERE published_at > datetime('now','-30 days')""").fetchone()[0]
        db.close()
        return {
            "total_victims":    total,
            "victims_30d":      recent_30d,
            "by_group":         [{"group": r[0], "count": r[1]} for r in by_group],
            "by_sector":        [{"sector": r[0], "count": r[1]} for r in by_sector],
            "by_country":       [{"country": r[0], "count": r[1]} for r in by_country],
        }
    except Exception as e:
        return {"error": str(e)}

# ── NEW: CVE Enrichment ───────────────────────────────────────────────────────
def cve_enrich(cve_id: str) -> Dict:
    """
    Enrich a CVE with data from NVD, EPSS, CISA KEV, and local DB.
    """
    result = {"cve_id": cve_id.upper(), "sources": []}
    # NVD API v2 (free, no key required)
    r = safe_get(f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id.upper()}",
                 timeout=TIMEOUT_LONG)
    if r and r.status_code == 200:
        try:
            data = r.json()
            vulns = data.get("vulnerabilities", [])
            if vulns:
                cve_data = vulns[0].get("cve", {})
                metrics  = cve_data.get("metrics", {})
                cvss_v3  = metrics.get("cvssMetricV31", metrics.get("cvssMetricV30", []))
                cvss_score = 0
                severity   = "UNKNOWN"
                if cvss_v3:
                    cvss_score = cvss_v3[0].get("cvssData",{}).get("baseScore", 0)
                    severity   = cvss_v3[0].get("cvssData",{}).get("baseSeverity", "UNKNOWN")
                descs = cve_data.get("descriptions", [])
                desc  = next((d["value"] for d in descs if d.get("lang") == "en"), "")
                result.update({
                    "description":  desc[:500],
                    "cvss_score":   cvss_score,
                    "severity":     severity,
                    "published":    cve_data.get("published",""),
                    "last_modified":cve_data.get("lastModified",""),
                    "references":   [r.get("url","") for r in cve_data.get("references",[])[:5]],
                    "cwe":          [w.get("description",[{}])[0].get("value","") for w in cve_data.get("weaknesses",[])[:3]],
                })
                result["sources"].append("nvd")
        except Exception:
            pass
    # EPSS score (free)
    epss = safe_get(f"https://api.first.org/data/v1/epss?cve={cve_id.upper()}")
    if epss and epss.status_code == 200:
        try:
            edata = epss.json().get("data", [])
            if edata:
                result["epss_score"]       = float(edata[0].get("epss", 0))
                result["epss_percentile"]  = float(edata[0].get("percentile", 0))
                result["sources"].append("epss")
        except Exception:
            pass
    # CISA KEV check (free)
    kev = safe_get("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
                   timeout=TIMEOUT_LONG)
    if kev and kev.status_code == 200:
        try:
            kev_list = kev.json().get("vulnerabilities", [])
            in_kev   = any(v.get("cveID","") == cve_id.upper() for v in kev_list)
            result["in_cisa_kev"]      = in_kev
            result["actively_exploited"] = in_kev
            if in_kev:
                kev_entry = next((v for v in kev_list if v.get("cveID","") == cve_id.upper()), {})
                result["kev_due_date"]    = kev_entry.get("dueDate","")
                result["kev_notes"]       = kev_entry.get("notes","")
            result["sources"].append("cisa_kev")
        except Exception:
            pass
    # Local DB cross-reference
    try:
        import sqlite3
        db  = sqlite3.connect("/opt/vhunt/data/vhunt.db")
        db.row_factory = sqlite3.Row
        cur = db.cursor()
        # IOC mentions
        ioc_count = cur.execute("SELECT COUNT(*) FROM iocs WHERE source LIKE ? OR value LIKE ?",
                                (f'%{cve_id}%', f'%{cve_id}%')).fetchone()[0]
        # News mentions
        news = cur.execute("SELECT title FROM news_feed WHERE title LIKE ? LIMIT 3",
                           (f'%{cve_id}%',)).fetchall()
        # Threat actors using this CVE
        actors = cur.execute("SELECT name FROM threat_actors WHERE ttps LIKE ? LIMIT 3",
                             (f'%{cve_id}%',)).fetchall()
        db.close()
        result["ioc_mentions"]   = ioc_count
        result["news_mentions"]  = [r[0] for r in news]
        result["threat_actors"]  = [r[0] for r in actors]
        result["sources"].append("local_db")
    except Exception:
        pass
    return result

# ── NEW: Hash Lookup ──────────────────────────────────────────────────────────
def hash_lookup(hash_value: str) -> Dict:
    """
    Lookup malware hash via MalwareBazaar (free, no key) + VirusTotal public.
    """
    result = {"hash": hash_value, "sources": []}
    # Detect hash type
    length = len(hash_value)
    if length == 64:   result["hash_type"] = "SHA256"
    elif length == 40: result["hash_type"] = "SHA1"
    elif length == 32: result["hash_type"] = "MD5"
    else:              result["hash_type"] = "unknown"
    # MalwareBazaar (free, no key)
    mb = safe_post(
        "https://mb-api.abuse.ch/api/v1/",
        data={"query": "get_info", "hash": hash_value},
        timeout=TIMEOUT_LONG
    )
    if mb and mb.status_code == 200:
        try:
            data = mb.json()
            if data.get("query_status") == "ok":
                sample = data.get("data", [{}])[0]
                result.update({
                    "malware_name":   sample.get("signature",""),
                    "malware_family": sample.get("tags",[]),
                    "file_type":      sample.get("file_type",""),
                    "file_size":      sample.get("file_size",0),
                    "first_seen":     sample.get("first_seen",""),
                    "last_seen":      sample.get("last_seen",""),
                    "reporter":       sample.get("reporter",""),
                    "intelligence":   sample.get("intelligence",{}),
                    "is_malicious":   True,
                    "threat_level":   "HIGH",
                })
                result["sources"].append("malwarebazaar")
            elif data.get("query_status") == "hash_not_found":
                result["is_malicious"] = False
                result["sources"].append("malwarebazaar")
        except Exception:
            pass
    # ThreatFox IOC check (free)
    tf = safe_post(
        "https://threatfox-api.abuse.ch/api/v1/",
        data={"query": "search_ioc", "search_term": hash_value},
        timeout=TIMEOUT_LONG
    )
    if tf and tf.status_code == 200:
        try:
            tfd = tf.json()
            if tfd.get("query_status") == "ok":
                iocs = tfd.get("data", [])
                result["threatfox"] = [{
                    "ioc_type":   i.get("ioc_type",""),
                    "malware":    i.get("malware",""),
                    "confidence": i.get("confidence_level",0),
                    "first_seen": i.get("first_seen",""),
                } for i in iocs[:5]]
                result["sources"].append("threatfox")
        except Exception:
            pass
    # VirusTotal community URL (no key needed for basic check)
    result["virustotal_url"] = f"https://www.virustotal.com/gui/file/{hash_value}"
    return result

# ── NEW: Certificate Transparency ────────────────────────────────────────────
def cert_transparency(domain: str) -> Dict:
    """Search crt.sh for certificates issued for a domain."""
    r = safe_get(f"https://crt.sh/?q={domain}&output=json", timeout=TIMEOUT_LONG)
    if not r or r.status_code != 200:
        return {"error": "crt.sh unavailable", "domain": domain}
    try:
        certs = r.json()
        unique = {}
        for cert in certs:
            cn = cert.get("common_name","").strip()
            if cn and cn not in unique:
                unique[cn] = {
                    "common_name":  cn,
                    "issuer":       cert.get("issuer_name",""),
                    "not_before":   cert.get("not_before",""),
                    "not_after":    cert.get("not_after",""),
                    "id":           cert.get("id"),
                }
        return {
            "domain":      domain,
            "total_certs": len(certs),
            "unique_names": list(unique.values())[:50],
        }
    except Exception as e:
        return {"error": str(e), "domain": domain}

# ── NEW: Typosquat Detection ───────────────────────────────────────────────────
def typosquat_check(domain: str) -> Dict:
    """Generate and check common typosquats of a domain."""
    import itertools
    name, _, tld = domain.rpartition('.')
    tld = tld or "com"
    # Generate variations
    variations = set()
    # Character substitution
    subs = {'a':'@','e':'3','i':'1','o':'0','s':'5','l':'1'}
    for i, ch in enumerate(name):
        if ch.lower() in subs:
            v = name[:i] + subs[ch.lower()] + name[i+1:]
            variations.add(f"{v}.{tld}")
    # Double letters
    for i in range(len(name)):
        v = name[:i] + name[i] + name[i:]
        variations.add(f"{v}.{tld}")
    # Missing letters
    for i in range(len(name)):
        v = name[:i] + name[i+1:]
        if len(v) > 2:
            variations.add(f"{v}.{tld}")
    # Common TLD swaps
    for alt_tld in ["net","org","io","co","info","biz"]:
        if alt_tld != tld:
            variations.add(f"{name}.{alt_tld}")
    # Adjacent key swaps
    adjacent = {'a':'aqws','b':'bgvn','c':'cxdv','d':'dsfe','e':'erws','f':'fgdr','g':'ghft','h':'hjgy','i':'iuoj','j':'jkhi','k':'klji','l':'lkop','m':'mnko','n':'nbhm','o':'opil','p':'pook','q':'qwa','r':'rtew','s':'saed','t':'tyrf','u':'uiye','v':'vbcf','w':'weqa','x':'xcza','y':'ytuh','z':'zxa'}
    for i, ch in enumerate(name.lower()):
        for sub in adjacent.get(ch, ""):
            v = name[:i] + sub + name[i+1:]
            variations.add(f"{v}.{tld}")
    # Check which ones resolve (DNS)
    active = []
    checked = 0
    for variant in list(variations)[:30]:  # limit checks
        try:
            socket.gethostbyname(variant)
            active.append({"domain": variant, "resolves": True})
        except Exception:
            pass
        checked += 1
    return {
        "original":   domain,
        "variations": len(variations),
        "checked":    checked,
        "active_typosquats": active,
        "risk": "HIGH" if active else "LOW",
        "all_variations": list(variations)[:50],
    }

# ── NEW: Phishing Kit Detection ───────────────────────────────────────────────
def phishing_kit_check(url: str) -> Dict:
    """Check a URL for phishing kit indicators."""
    if not url.startswith("http"):
        url = "http://" + url
    result = {"url": url, "indicators": [], "risk_score": 0, "verdict": "UNKNOWN"}
    # OpenPhish (free feed)
    r = safe_get("https://openphish.com/feed.txt", timeout=TIMEOUT_LONG)
    if r and r.status_code == 200:
        domain = url.split("/")[2] if "/" in url else url
        if domain in r.text or url in r.text:
            result["indicators"].append("Found in OpenPhish feed")
            result["risk_score"] += 80
    # PhishTank basic check
    phishtank_url = f"https://checkurl.phishtank.com/checkurl/"
    result["phishtank_check"] = phishtank_url
    # Suspicious pattern checks
    domain = url.split("/")[2] if "/" in url else url
    suspicious_patterns = [
        (r'\d{3,}\.\d{3,}\.\d{3,}\.\d{3,}',  "IP address as hostname",    30),
        (r'(paypal|amazon|google|apple|microsoft|facebook|instagram|netflix)[^.]{1,10}\.',
                                               "Brand impersonation",        50),
        (r'\.tk$|\.ml$|\.ga$|\.cf$',          "Free/suspicious TLD",        20),
        (r'login|signin|account|verify|update|secure|banking',
                                               "Credential harvesting path", 15),
        (r'[a-z]{20,}\.', "Excessively long random domain", 25),
    ]
    for pattern, desc, score in suspicious_patterns:
        if re.search(pattern, url, re.IGNORECASE):
            result["indicators"].append(desc)
            result["risk_score"] += score
    result["risk_score"]  = min(result["risk_score"], 100)
    result["verdict"] = "PHISHING" if result["risk_score"] >= 60 else "SUSPICIOUS" if result["risk_score"] >= 30 else "LIKELY_CLEAN"
    return result

# ── EXISTING: Layer 3 ─────────────────────────────────────────────────────────
def gdelt_search(keyword: str, timespan: str = "LAST7DAYS") -> Dict:
    r = safe_get("https://api.gdeltproject.org/api/v2/summary/summary",
                 params={"d":"web","t":"summary","k":keyword,"ts":"full","tf":timespan})
    if not r or r.status_code != 200:
        return {"error": "GDELT unavailable", "keyword": keyword}
    try:
        return {"keyword": keyword, "timespan": timespan, "summary": r.json()}
    except Exception:
        return {"keyword": keyword, "raw": r.text[:500]}

def occrp_search(query: str) -> Dict:
    r = safe_get("https://aleph.occrp.org/api/2/entities",
                 params={"q": query, "limit": 10},
                 headers={"Authorization": "ApiKey public"})
    if not r or r.status_code != 200:
        return {"error": f"OCCRP returned {r.status_code if r else 'no response'}", "query": query}
    try:
        data    = r.json()
        results = data.get("results",[])
        return {
            "query":   query,
            "total":   data.get("total",{}).get("value",0),
            "results": [{
                "id": e.get("id"), "caption": e.get("caption",""),
                "schema": e.get("schema",""),
                "collection": e.get("collection",{}).get("label",""),
                "properties": {k: v[:2] if isinstance(v, list) else v
                               for k, v in (e.get("properties",{}) or {}).items()
                               if k in ("name","nationality","birthDate","country","address","email")}
            } for e in results[:10]]
        }
    except Exception as e:
        return {"error": str(e), "query": query}

def paste_search(keyword: str) -> Dict:
    encoded = requests.utils.quote(keyword)
    return {
        "keyword":    keyword,
        "search_url": f"https://www.google.com/search?q=site:pastebin.com+%22{encoded}%22",
        "note":       "Open in browser to find paste mentions",
        "alternative":f"https://psbdmp.ws/api/v3/search/{encoded}",
    }

# ═══════════════════════════════════════════════════════════════
# LAYER 4 — SPECIALIST
# ═══════════════════════════════════════════════════════════════

def sanctions_check(name: str) -> Dict:
    encoded = requests.utils.quote(name)
    return {
        "name": name,
        "search_urls": {
            "OFAC_SDN":      f"https://sanctionssearch.ofac.treas.gov/?s={encoded}",
            "UN_Sanctions":  f"https://scsanctions.un.org/search/?searchTerm={encoded}",
            "OpenSanctions": f"https://www.opensanctions.org/search/?q={encoded}",
        },
        "note": "Check URLs manually or use OpenSanctions API with free key"
    }

def opensanctions_check(name: str, api_key: str = "") -> Dict:
    if not api_key:
        encoded = requests.utils.quote(name)
        return {"name": name, "note": "Get free API key at opensanctions.org",
                "manual_url": f"https://www.opensanctions.org/search/?q={encoded}"}
    r = safe_get(f"https://api.opensanctions.org/search/default?q={name}",
                 headers={"Authorization": f"ApiKey {api_key}"})
    if not r or r.status_code != 200:
        return {"error": f"OpenSanctions returned {r.status_code if r else 'no response'}"}
    data    = r.json()
    results = data.get("results",[])
    return {
        "name": name, "total_matches": data.get("total",0),
        "matches": [{"id": e.get("id"), "caption": e.get("caption",""),
                     "schema": e.get("schema",""), "datasets": e.get("datasets",[]),
                     "score": e.get("score",0)} for e in results[:5]]
    }

def flight_tracker(callsign: str) -> Dict:
    r = safe_get("https://opensky-network.org/api/states/all",
                 params={"callsign": callsign.upper().ljust(8)})
    if not r or r.status_code != 200:
        return {"callsign": callsign,
                "note": "OpenSky may require free account",
                "manual_url": f"https://www.flightradar24.com/{callsign}",
                "adsbexchange": f"https://globe.adsbexchange.com/?icao={callsign}"}
    data   = r.json()
    states = data.get("states",[]) or []
    if not states:
        return {"callsign": callsign, "status": "Not found or not airborne"}
    s = states[0]
    return {"callsign": callsign, "icao24": s[0], "origin_country": s[2],
            "longitude": s[5], "latitude": s[6], "altitude": s[7],
            "velocity": s[9], "heading": s[10], "on_ground": s[8]}

def linguistic_analysis(text: str) -> Dict:
    from modules.ai_provider import call_ai
    from modules.ai_engine import _extract_json
    prompt = f"""You are a linguistic forensics expert. Analyze this text for authorship indicators.
Text: {text[:1000]}
Return ONLY JSON:
{{"estimated_language_proficiency":"native|fluent|intermediate|basic","likely_native_language":"language or unknown","writing_style":"formal|informal|technical|academic","notable_patterns":["pattern1"],"regional_indicators":["indicator1"],"vocabulary_level":"high|medium|low","technical_knowledge":"high|medium|low|none","potential_background":"brief assessment","confidence":0,"summary":"2-sentence forensic assessment"}}"""
    try:
        raw = call_ai(prompt, max_tokens=1000, task="correlate")
        return _extract_json(raw)
    except Exception as e:
        return {"error": str(e)}

# ── NEW: Threat Actor OSINT ───────────────────────────────────────────────────
def threat_actor_osint(actor_name: str) -> Dict:
    """
    Aggregate OSINT on a threat actor from multiple sources.
    """
    result = {"actor": actor_name, "sources": {}}
    # MISP Galaxy (free, no key)
    r = safe_get(
        f"https://raw.githubusercontent.com/MISP/misp-galaxy/main/clusters/threat-actor.json",
        timeout=TIMEOUT_LONG
    )
    if r and r.status_code == 200:
        try:
            galaxy = r.json()
            values = galaxy.get("values", [])
            for entry in values:
                if actor_name.lower() in entry.get("value","").lower():
                    result["sources"]["misp_galaxy"] = {
                        "name":        entry.get("value",""),
                        "description": entry.get("description","")[:300],
                        "synonyms":    entry.get("meta",{}).get("synonyms",[])[:5],
                        "country":     entry.get("meta",{}).get("country",""),
                        "refs":        entry.get("meta",{}).get("refs",[])[:3],
                        "cfr_target_category": entry.get("meta",{}).get("cfr-target-category",[]),
                    }
                    break
        except Exception:
            pass
    # Local DB
    try:
        import sqlite3
        db  = sqlite3.connect("/opt/vhunt/data/vhunt.db")
        db.row_factory = sqlite3.Row
        cur = db.cursor()
        row = cur.execute("SELECT * FROM threat_actors WHERE name LIKE ? LIMIT 1",
                          (f"%{actor_name}%",)).fetchone()
        if row:
            result["sources"]["local_db"] = dict(row)
        # Campaigns
        camps = cur.execute("SELECT name, sectors, description FROM campaigns WHERE actor LIKE ? LIMIT 5",
                            (f"%{actor_name}%",)).fetchall()
        if camps:
            result["sources"]["campaigns"] = [dict(c) for c in camps]
        # Recent IOCs
        iocs = cur.execute("""SELECT value, type, malware_family FROM iocs
                               WHERE source LIKE ? OR malware_family LIKE ?
                               ORDER BY created_at DESC LIMIT 10""",
                           (f"%{actor_name}%", f"%{actor_name}%")).fetchall()
        if iocs:
            result["sources"]["recent_iocs"] = [dict(i) for i in iocs]
        db.close()
    except Exception:
        pass
    # GDELT news mentions
    gdelt = gdelt_search(actor_name, "LAST30DAYS")
    if not gdelt.get("error"):
        result["sources"]["gdelt"] = gdelt
    return result

# ── NEW: ThreatFox IOC Lookup ─────────────────────────────────────────────────
def threatfox_lookup(ioc: str) -> Dict:
    """Lookup IOC in ThreatFox (free, no key)."""
    payload = {"query": "search_ioc", "search_term": ioc}
    r = safe_post("https://threatfox-api.abuse.ch/api/v1/", data=payload, timeout=TIMEOUT_LONG)
    if not r or r.status_code != 200:
        return {"error": "ThreatFox unavailable", "ioc": ioc}
    try:
        data   = r.json()
        status = data.get("query_status","")
        if status == "no_result":
            return {"ioc": ioc, "found": False, "malware": [], "source": "threatfox"}
        if status == "ok":
            iocs = data.get("data",[])
            return {
                "ioc":    ioc,
                "found":  True,
                "source": "threatfox",
                "results": [{
                    "ioc_type":      i.get("ioc_type",""),
                    "malware":       i.get("malware",""),
                    "malware_family":i.get("malware_printable",""),
                    "confidence":    i.get("confidence_level",0),
                    "first_seen":    i.get("first_seen",""),
                    "last_seen":     i.get("last_seen",""),
                    "tags":          i.get("tags",[]),
                    "threat_type":   i.get("threat_type",""),
                } for i in iocs[:10]]
            }
        return {"ioc": ioc, "raw": data, "source": "threatfox"}
    except Exception as e:
        return {"error": str(e), "ioc": ioc}

# ── Existing corporate research ────────────────────────────────────────────────
def company_lookup(company_name: str) -> Dict:
    r = safe_get("https://api.opencorporates.com/v0.4/companies/search",
                 params={"q": company_name, "format": "json"})
    encoded = requests.utils.quote(company_name)
    if not r or r.status_code in (401, None):
        return {
            "company": company_name,
            "note":     "OpenCorporates free tier limited.",
            "manual_url": f"https://opencorporates.com/companies?q={encoded}",
            "icij_url":   f"https://offshoreleaks.icij.org/search?q={encoded}",
        }
    try:
        data      = r.json()
        companies = data.get("results",{}).get("companies",[])
        return {
            "company": company_name,
            "total":   data.get("results",{}).get("total_count",0),
            "results": [{
                "name":         c.get("company",{}).get("name",""),
                "jurisdiction": c.get("company",{}).get("jurisdiction_code",""),
                "number":       c.get("company",{}).get("company_number",""),
                "status":       c.get("company",{}).get("current_status",""),
                "incorporated": c.get("company",{}).get("incorporation_date",""),
                "url":          c.get("company",{}).get("opencorporates_url",""),
            } for c in companies[:5]]
        }
    except Exception as e:
        return {"error": str(e)}

def icij_offshore_search(name: str) -> Dict:
    r    = safe_get("https://offshoreleaks.icij.org/api/search",
                    params={"q": name, "c":"","j":"","e":""})
    encoded = requests.utils.quote(name)
    if not r or r.status_code != 200:
        return {"name": name,
                "manual_url": f"https://offshoreleaks.icij.org/search?q={encoded}",
                "note": "ICIJ Offshore Leaks — Panama Papers, Pandora Papers, etc."}
    try:
        data = r.json()
        return {"name": name, "total": data.get("total",0), "results": data.get("nodes",[])[:10]}
    except Exception:
        return {"name": name, "manual_url": f"https://offshoreleaks.icij.org/search?q={encoded}"}

# ═══════════════════════════════════════════════════════════════
# COMPREHENSIVE REPORTS
# ═══════════════════════════════════════════════════════════════

def full_ip_report(ip: str) -> Dict:
    report = {"ip": ip, "timestamp": datetime.now().isoformat()}
    report["geolocation"]  = ip_geolocation(ip)
    report["shodan"]       = shodan_internetdb(ip)
    report["reverse_ip"]   = reverse_ip(ip)
    report["asn"]          = asn_lookup(ip)
    report["threat_score"] = asn_threat_score(ip)
    report["threatfox"]    = threatfox_lookup(ip)
    return report

def full_domain_report(domain: str) -> Dict:
    report = {"domain": domain, "timestamp": datetime.now().isoformat()}
    report["whois"]      = whois_lookup(domain)
    report["dns"]        = dns_lookup(domain)
    report["subdomains"] = subdomain_enum(domain)
    report["certs"]      = cert_transparency(domain)
    report["typosquats"] = typosquat_check(domain)
    return report

def full_entity_report(entity: str, entity_type: str = "auto") -> Dict:
    report = {"entity": entity, "type": entity_type, "timestamp": datetime.now().isoformat()}
    if entity_type == "auto":
        if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", entity):
            entity_type = "ip"
        elif "@" in entity:
            entity_type = "email"
        elif re.match(r'^[A-Fa-f0-9]{32,64}$', entity):
            entity_type = "hash"
        elif entity.upper().startswith("CVE-"):
            entity_type = "cve"
        elif " " in entity or entity.replace("-","").replace("_","").isalpha():
            entity_type = "person"
        else:
            entity_type = "domain"
        report["type"] = entity_type
    if entity_type   == "ip":     report.update(full_ip_report(entity))
    elif entity_type == "domain": report.update(full_domain_report(entity))
    elif entity_type == "hash":   report["hash_lookup"] = hash_lookup(entity)
    elif entity_type == "cve":    report["cve_enrich"]  = cve_enrich(entity)
    elif entity_type == "email":
        report["username_search"] = username_search(entity.split("@")[0])
        report["breach_check"]    = {"note": "Add HIBP_API_KEY to .env for breach checking"}
    elif entity_type == "person":
        report["sanctions"]   = sanctions_check(entity)
        report["occrp"]       = occrp_search(entity)
        report["icij"]        = icij_offshore_search(entity)
        report["company"]     = company_lookup(entity)
        report["actor_osint"] = threat_actor_osint(entity)
    return report
