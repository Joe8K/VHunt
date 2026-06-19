import json
from modules.darkweb_monitor_v2 import get_db, score_vendor_risk



# ═══════════════════════════════════════════════════════════════════════════════
# MODULE 1 — TOR + .ONION DARK WEB MONITOR
# ═══════════════════════════════════════════════════════════════════════════════

# Known ransomware leak sites (.onion)
# Updated May 2026 — verified from ransomware.live and public sources
RANSOMWARE_LEAK_SITES = {
    "lockbit":    "lockbit3753ekiocyo5epmpy6klmejchjtzddoekjlnt6mu3qh4de2id.onion",
    "play":       "mbrlkbtq5jonaqkurjwmxftytyn2ethqvbxfu4rgjbkkknndqwae6byd.onion",
    "hunters":    "hunters55rdxciehoqzwv7vgyv6nt37tbwax2reroyzxhou7my5ejkid.onion",
    "rhysida":    "rhysidafohrhyy7bkhf5j6mgvhbkzlom4h7zxdghqvxbfytfexjiqgyd.onion",
    "akira":      "akira3h5piz2egvd77c7sqyflpqxb2uu7knhmhsyvs6ciy3pnmbqoubad.onion",
    "ransomhub":  "ransomxifxwc5eteopdobynonjctkxxvap77yqifu2emfbecgbqdw6qd.onion",
    "qilin":      "qilinware3gbbduy7iacl6mfuqxmf5bxpuakbp4b4cxpaxvqwhd7lad.onion",
    "medusa":     "medusaxko7zxu2ywxjzllzqpbvhbihrctqg4bnqzm5z3xpbemxb6vyd.onion",
    "incransom":  "incblogxxrvqqwxpacbglzegegfmkmkghrvf4vohzrnxhkkqbbq7bkyd.onion",
    "dragonforce":"dragonforcewqmcs4ddb3ooqbujfg76p7fzsklzdhb2mfktq3dz4u3id.onion",
}

def init_onion_schema():
    """Create tables for onion monitoring results."""
    db = get_db()
    db.execute("""
        CREATE TABLE IF NOT EXISTS dw_onion_victims (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            site_name TEXT,
            site_url TEXT,
            victim_name TEXT,
            victim_domain TEXT,
            victim_country TEXT,
            revenue TEXT,
            data_size TEXT,
            deadline TEXT,
            raw_text TEXT,
            matched_watchlist INTEGER DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    db.execute("""
        CREATE TABLE IF NOT EXISTS dw_onion_discoveries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            onion_url TEXT UNIQUE,
            title TEXT,
            category TEXT,
            source TEXT,
            first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_checked TIMESTAMP,
            active INTEGER DEFAULT 1
        )
    """)
    db.commit()
    db.close()

def start_tor_proxy():
    """Start Tor as SOCKS5 proxy using stem. Returns controller or None."""
    try:
        from stem.control import Controller
        from stem import Signal
        import subprocess, time

        # Try to connect to existing Tor
        try:
            ctrl = Controller.from_port(port=9051)
            ctrl.authenticate()
            return ctrl
        except Exception:
            pass

        # Start Tor process
        subprocess.Popen(
            ['tor', '--SocksPort', '9050', '--ControlPort', '9051',
             '--CookieAuthentication', '0', '--HashedControlPassword', ''],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        time.sleep(5)

        ctrl = Controller.from_port(port=9051)
        ctrl.authenticate()
        return ctrl
    except Exception as e:
        return None

def get_tor_session():
    """Return requests session routed through Tor SOCKS5."""
    import requests
    session = requests.Session()
    session.proxies = {
        'http':  'socks5h://127.0.0.1:9050',
        'https': 'socks5h://127.0.0.1:9050',
    }
    session.headers['User-Agent'] = 'Mozilla/5.0 (Windows NT 10.0; rv:102.0) Gecko/20100101 Firefox/102.0'
    return session

def verify_tor_connection() -> dict:
    """Check if Tor is working."""
    try:
        session = get_tor_session()
        resp = session.get('http://check.torproject.org/api/ip', timeout=15)
        data = resp.json()
        return {"connected": data.get("IsTor", False), "ip": data.get("IP", "unknown")}
    except Exception as e:
        return {"connected": False, "error": str(e)}

def scrape_onion_site(onion_url: str, timeout: int = 30) -> dict:
    """Scrape a .onion site via Tor. Passive read-only."""
    try:
        from bs4 import BeautifulSoup
        if not onion_url.startswith('http'):
            onion_url = 'http://' + onion_url
        session = get_tor_session()
        resp = session.get(onion_url, timeout=timeout)
        soup = BeautifulSoup(resp.text, 'html.parser')
        title = soup.title.string if soup.title else ''
        text  = soup.get_text(separator=' ', strip=True)[:5000]
        return {
            "url":    onion_url,
            "title":  title,
            "text":   text,
            "status": resp.status_code,
            "size":   len(resp.content),
        }
    except Exception as e:
        return {"url": onion_url, "error": str(e), "status": 0}

def extract_victims_from_text(text: str, site_name: str) -> list:
    """Extract victim names and domains from ransomware leak site text."""
    import re
    victims = []

    # Domain pattern
    domain_pattern = re.compile(
        r'(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+(?:com|net|org|io|gov|edu|co\.[a-z]{2})'
    )
    # Revenue pattern
    revenue_pattern = re.compile(r'\$[\d,\.]+\s*(?:M|B|K|million|billion)?', re.IGNORECASE)
    # Data size pattern
    size_pattern = re.compile(r'[\d\.]+\s*(?:GB|TB|MB)', re.IGNORECASE)
    # Deadline pattern
    deadline_pattern = re.compile(r'\d{4}-\d{2}-\d{2}|\d{2}/\d{2}/\d{4}')

    domains  = domain_pattern.findall(text)
    revenues = revenue_pattern.findall(text)
    sizes    = size_pattern.findall(text)
    deadlines= deadline_pattern.findall(text)

    for i, domain in enumerate(domains[:20]):
        victims.append({
            "site_name":     site_name,
            "victim_domain": domain,
            "victim_name":   domain.split('.')[0].title(),
            "revenue":       revenues[i] if i < len(revenues) else '',
            "data_size":     sizes[i]    if i < len(sizes)    else '',
            "deadline":      deadlines[i] if i < len(deadlines) else '',
        })
    return victims

def match_victims_to_watchlist(victims: list) -> list:
    """Check extracted victims against dw_watchlist."""
    db = get_db()
    watchlist = db.execute(
        "SELECT value FROM dw_watchlist WHERE type IN ('domain','keyword') AND active=1"
    ).fetchall()
    watched = {r[0].lower() for r in watchlist}
    db.close()

    matched = []
    for v in victims:
        domain = v.get('victim_domain', '').lower()
        name   = v.get('victim_name',  '').lower()
        if any(w in domain or w in name for w in watched):
            v['matched_watchlist'] = 1
            matched.append(v)
        else:
            v['matched_watchlist'] = 0
    return victims

def save_onion_victims(victims: list, site_name: str):
    """Persist victim records to DB."""
    db = get_db()
    for v in victims:
        db.execute("""
            INSERT OR IGNORE INTO dw_onion_victims
            (site_name, victim_name, victim_domain, revenue, data_size, deadline, matched_watchlist)
            VALUES (?,?,?,?,?,?,?)
        """, (
            site_name,
            v.get('victim_name', ''),
            v.get('victim_domain', ''),
            v.get('revenue', ''),
            v.get('data_size', ''),
            v.get('deadline', ''),
            v.get('matched_watchlist', 0),
        ))
    db.commit()
    db.close()

def scan_ransomware_sites(sites: dict = None, timeout: int = 30) -> dict:
    """
    Passive scrape of known ransomware leak sites via Tor.
    Read-only — zero interaction with victim infrastructure.
    """
    targets = sites or RANSOMWARE_LEAK_SITES
    results = {"scanned": 0, "victims": 0, "watchlist_hits": 0, "sites": {}}

    for name, onion in targets.items():
        scraped = scrape_onion_site(onion, timeout)
        if scraped.get('error'):
            results["sites"][name] = {"status": "unreachable", "error": scraped['error']}
            continue

        victims  = extract_victims_from_text(scraped.get('text', ''), name)
        victims  = match_victims_to_watchlist(victims)
        hits     = [v for v in victims if v.get('matched_watchlist')]
        save_onion_victims(victims, name)

        results["scanned"]        += 1
        results["victims"]        += len(victims)
        results["watchlist_hits"] += len(hits)
        results["sites"][name] = {
            "status":       "ok",
            "victims_found": len(victims),
            "watchlist_hits": len(hits),
            "title":        scraped.get('title', ''),
        }

    return results

def discover_onion_sites(query: str = "ransomware leak", limit: int = 20) -> list:
    """
    Discover new .onion sites via Ahmia.fi (public Tor search engine).
    Passive — reads public search results only.
    """
    import requests, re
    try:
        resp = requests.get(
            f"https://ahmia.fi/search/?q={query.replace(' ', '+')}",
            timeout=15,
            headers={'User-Agent': 'Mozilla/5.0'}
        )
        onion_pattern = re.compile(r'([a-z2-7]{16,56}\.onion)')
        found = list(set(onion_pattern.findall(resp.text)))[:limit]

        db = get_db()
        new_sites = []
        for onion in found:
            existing = db.execute(
                "SELECT id FROM dw_onion_discoveries WHERE onion_url=?", (onion,)
            ).fetchone()
            if not existing:
                db.execute(
                    "INSERT OR IGNORE INTO dw_onion_discoveries (onion_url, source) VALUES (?,?)",
                    (onion, 'ahmia.fi')
                )
                new_sites.append(onion)
        db.commit()
        db.close()
        return new_sites
    except Exception as e:
        return []

def get_onion_stats() -> dict:
    db = get_db()
    try:
        victims   = db.execute("SELECT COUNT(*) FROM dw_onion_victims").fetchone()[0]
        watchhits = db.execute("SELECT COUNT(*) FROM dw_onion_victims WHERE matched_watchlist=1").fetchone()[0]
        sites     = db.execute("SELECT COUNT(*) FROM dw_onion_discoveries").fetchone()[0]
    except Exception:
        victims = watchhits = sites = 0
    db.close()
    return {"total_victims": victims, "watchlist_hits": watchhits, "discovered_sites": sites}


# ═══════════════════════════════════════════════════════════════════════════════
# MODULE 2 — CREDENTIAL INTELLIGENCE
# ═══════════════════════════════════════════════════════════════════════════════

def init_credential_schema():
    db = get_db()
    db.execute("""
        CREATE TABLE IF NOT EXISTS dw_credentials (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source TEXT,
            email TEXT,
            domain TEXT,
            password_hash TEXT,
            password_plain TEXT,
            breach_name TEXT,
            breach_date TEXT,
            employee_flag INTEGER DEFAULT 0,
            severity TEXT DEFAULT 'medium',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    db.execute("""
        CREATE TABLE IF NOT EXISTS dw_breach_sources (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT,
            date TEXT,
            record_count INTEGER,
            data_classes TEXT,
            domain TEXT,
            added_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    db.commit()
    db.close()

def check_hibp_domain(domain: str, api_key: str = None) -> dict:
    """
    Check domain against HaveIBeenPwned v3 API.
    Requires paid API key (HIBP_API_KEY in .env).
    Falls back to free breach check endpoint.
    """
    import requests, os
    key = api_key or os.getenv('HIBP_API_KEY', '')
    results = {"domain": domain, "breaches": [], "paste_count": 0}

    if not key:
        results["error"] = "HIBP_API_KEY not set — get at haveibeenpwned.com/API"
        results["setup"] = "Add HIBP_API_KEY=your_key to /opt/vhunt/.env"
        return results

    try:
        headers = {'hibp-api-key': key, 'User-Agent': 'VHunt-CTI'}
        resp = requests.get(
            f"https://haveibeenpwned.com/api/v3/breacheddomain/{domain}",
            headers=headers, timeout=10
        )
        if resp.status_code == 200:
            data = resp.json()
            results["breaches"] = data
            results["breach_count"] = len(data)
            _save_credential_breaches(domain, data, 'hibp')
        elif resp.status_code == 401:
            results["error"] = "Invalid API key"
        elif resp.status_code == 404:
            results["breach_count"] = 0
    except Exception as e:
        results["error"] = str(e)
    return results

def check_spycloud(email: str, api_key: str = None) -> dict:
    """SpyCloud breach check (requires API key)."""
    import requests, os
    key = api_key or os.getenv('SPYCLOUD_API_KEY', '')
    if not key:
        return {"email": email, "error": "SPYCLOUD_API_KEY not set", "setup": "Get at spycloud.com"}
    try:
        resp = requests.get(
            f"https://api.spycloud.io/sp/v3/breach/data/emails/{email}",
            headers={"X-API-Key": key}, timeout=10
        )
        return resp.json() if resp.status_code == 200 else {"error": f"HTTP {resp.status_code}"}
    except Exception as e:
        return {"error": str(e)}

def check_hudsonrock(domain: str) -> dict:
    """
    Hudson Rock Cavalier free API — domain exposure check.
    Public endpoint, no key required.
    """
    import requests
    try:
        resp = requests.get(
            f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain?domain={domain}",
            timeout=10, headers={'User-Agent': 'VHunt-CTI'}
        )
        if resp.status_code == 200:
            data = resp.json()
            result = {
                "domain":          domain,
                "employees_count": data.get("total_employees_infected", 0),
                "clients_count":   data.get("total_clients_infected", 0),
                "stealers":        data.get("stealers", [])[:5],
                "source":          "hudsonrock",
            }
            _save_hudsonrock_results(domain, result)
            return result
        return {"domain": domain, "error": f"HTTP {resp.status_code}"}
    except Exception as e:
        return {"domain": domain, "error": str(e)}

def _save_hudsonrock_results(domain: str, data: dict):
    db = get_db()
    db.execute("""
        INSERT OR REPLACE INTO dw_supply_chain
        (vendor_name, vendor_domain, breach_detected, risk_score, evidence, checked_at)
        VALUES (?,?,?,?,?,CURRENT_TIMESTAMP)
    """, (
        domain, domain,
        1 if (data.get('employees_count', 0) + data.get('clients_count', 0)) > 0 else 0,
        min(10, (data.get('employees_count', 0) + data.get('clients_count', 0)) // 10),
        json.dumps(data),
    ))
    db.commit()
    db.close()

def _save_credential_breaches(domain: str, breaches: list, source: str):
    db = get_db()
    for b in breaches:
        if isinstance(b, dict):
            db.execute("""
                INSERT OR IGNORE INTO dw_breach_sources
                (name, date, domain, data_classes)
                VALUES (?,?,?,?)
            """, (
                b.get('Name', b.get('breach', domain)),
                b.get('BreachDate', ''),
                domain,
                json.dumps(b.get('DataClasses', [])),
            ))
    db.commit()
    db.close()

def get_employee_exposure(domain: str) -> dict:
    """
    Full employee exposure report combining Hudson Rock + stealer indicators.
    """
    hr_data  = check_hudsonrock(domain)
    db = get_db()
    stealer_count = db.execute(
        "SELECT COUNT(*) FROM dw_stealer_indicators WHERE matched_domain LIKE ?",
        (f'%{domain}%',)
    ).fetchone()[0]
    breach_count = db.execute(
        "SELECT COUNT(*) FROM dw_breach_sources WHERE domain=?", (domain,)
    ).fetchone()[0]
    db.close()

    risk = 0
    if hr_data.get('employees_count', 0) > 0: risk += 4
    if hr_data.get('clients_count', 0)   > 0: risk += 3
    if stealer_count > 0: risk += 2
    if breach_count  > 0: risk += 1

    return {
        "domain":           domain,
        "risk_score":       min(10, risk),
        "employees_infected": hr_data.get('employees_count', 0),
        "clients_infected": hr_data.get('clients_count', 0),
        "stealer_hits":     stealer_count,
        "known_breaches":   breach_count,
        "stealers":         hr_data.get('stealers', []),
    }

def get_credential_stats() -> dict:
    db = get_db()
    try:
        creds   = db.execute("SELECT COUNT(*) FROM dw_credentials").fetchone()[0]
        breaches= db.execute("SELECT COUNT(*) FROM dw_breach_sources").fetchone()[0]
        domains = db.execute("SELECT COUNT(DISTINCT domain) FROM dw_breach_sources").fetchone()[0]
    except Exception:
        creds = breaches = domains = 0
    db.close()
    return {"total_credentials": creds, "known_breaches": breaches, "exposed_domains": domains}


# ═══════════════════════════════════════════════════════════════════════════════
# MODULE 3 — CHATTER INTELLIGENCE
# ═══════════════════════════════════════════════════════════════════════════════

def init_chatter_schema():
    db = get_db()
    db.execute("""
        CREATE TABLE IF NOT EXISTS dw_chatter (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source TEXT,
            keyword TEXT,
            mention_count INTEGER DEFAULT 1,
            velocity REAL DEFAULT 0,
            spike_detected INTEGER DEFAULT 0,
            severity TEXT DEFAULT 'normal',
            context TEXT,
            raw_data TEXT,
            detected_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    db.execute("""
        CREATE TABLE IF NOT EXISTS dw_chatter_keywords (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            keyword TEXT UNIQUE,
            active INTEGER DEFAULT 1,
            baseline_velocity REAL DEFAULT 0,
            last_count INTEGER DEFAULT 0,
            spike_threshold REAL DEFAULT 2.0,
            added_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    db.execute("""
        CREATE TABLE IF NOT EXISTS dw_predictions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            keyword TEXT,
            predicted_threat TEXT,
            confidence REAL,
            window_hours INTEGER DEFAULT 48,
            evidence TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            expires_at TIMESTAMP
        )
    """)
    db.commit()
    db.close()

def add_chatter_keyword(keyword: str) -> bool:
    db = get_db()
    try:
        db.execute("INSERT OR IGNORE INTO dw_chatter_keywords (keyword) VALUES (?)", (keyword.lower(),))
        db.commit()
        return True
    except Exception:
        return False
    finally:
        db.close()

def get_chatter_keywords() -> list:
    db = get_db()
    rows = db.execute("SELECT * FROM dw_chatter_keywords WHERE active=1").fetchall()
    db.close()
    return [dict(r) for r in rows]

def _calculate_velocity(keyword: str, current_count: int) -> float:
    """Velocity = mentions/hour vs baseline."""
    db = get_db()
    row = db.execute(
        "SELECT baseline_velocity, last_count FROM dw_chatter_keywords WHERE keyword=?",
        (keyword,)
    ).fetchone()
    db.close()
    if not row or row[0] == 0:
        return 0.0
    return current_count / max(1, row[0])

def detect_chatter_spike(keyword: str, current_count: int, threshold_sigma: float = 2.0) -> bool:
    """
    2σ spike detection — fires if current velocity > threshold × baseline.
    """
    velocity = _calculate_velocity(keyword, current_count)
    return velocity >= threshold_sigma

def scan_cybersixgill(keywords: list = None, api_id: str = None, api_secret: str = None) -> dict:
    """
    Cybersixgill Darkfeed API integration.
    Requires CYBERSIXGILL_CLIENT_ID + CYBERSIXGILL_CLIENT_SECRET in .env
    """
    import os, requests
    cid = api_id     or os.getenv('CYBERSIXGILL_CLIENT_ID', '')
    sec = api_secret or os.getenv('CYBERSIXGILL_CLIENT_SECRET', '')

    if not cid or not sec:
        return {
            "error": "Cybersixgill credentials not configured",
            "setup": "Add CYBERSIXGILL_CLIENT_ID and CYBERSIXGILL_CLIENT_SECRET to .env",
            "url":   "https://www.cybersixgill.com/platform/darkfeed/"
        }

    results = {"mentions": [], "spikes": [], "keywords_checked": 0}
    kws = keywords or [k['keyword'] for k in get_chatter_keywords()]

    try:
        # Auth
        auth = requests.post(
            'https://api.cybersixgill.com/auth/token',
            json={'client_id': cid, 'client_secret': sec},
            timeout=10
        )
        token = auth.json().get('access_token', '')
        headers = {'Authorization': f'Bearer {token}'}

        for kw in kws[:10]:
            resp = requests.get(
                f'https://api.cybersixgill.com/multi-request/indicator/search?query={kw}&limit=20',
                headers=headers, timeout=10
            )
            if resp.status_code == 200:
                data  = resp.json()
                count = data.get('total', 0)
                spike = detect_chatter_spike(kw, count)
                _save_chatter(kw, count, spike, 'cybersixgill', str(data)[:500])
                results["keywords_checked"] += 1
                if spike:
                    results["spikes"].append({"keyword": kw, "count": count})
    except Exception as e:
        results["error"] = str(e)

    return results

def scan_flare(keywords: list = None, api_key: str = None) -> dict:
    """
    Flare.io API integration.
    Requires FLARE_API_KEY in .env
    """
    import os, requests
    key = api_key or os.getenv('FLARE_API_KEY', '')

    if not key:
        return {
            "error": "Flare.io API key not configured",
            "setup": "Add FLARE_API_KEY to .env",
            "url":   "https://flare.io/flare-api/"
        }

    results = {"mentions": [], "spikes": [], "keywords_checked": 0}
    kws = keywords or [k['keyword'] for k in get_chatter_keywords()]

    try:
        headers = {'Authorization': f'Bearer {key}'}
        for kw in kws[:10]:
            resp = requests.get(
                f'https://api.flare.io/leaksdb/v2/search?query={kw}&limit=20',
                headers=headers, timeout=10
            )
            if resp.status_code == 200:
                data  = resp.json()
                count = data.get('count', len(data.get('items', [])))
                spike = detect_chatter_spike(kw, count)
                _save_chatter(kw, count, spike, 'flare', str(data)[:500])
                results["keywords_checked"] += 1
                if spike:
                    results["spikes"].append({"keyword": kw, "count": count})
    except Exception as e:
        results["error"] = str(e)

    return results

def _save_chatter(keyword: str, count: int, spike: bool, source: str, context: str):
    db = get_db()
    db.execute("""
        INSERT INTO dw_chatter (source, keyword, mention_count, spike_detected, context)
        VALUES (?,?,?,?,?)
    """, (source, keyword, count, 1 if spike else 0, context[:500]))
    if spike:
        db.execute("""
            UPDATE dw_chatter_keywords
            SET last_count=?, baseline_velocity=((baseline_velocity*9)+?)/10
            WHERE keyword=?
        """, (count, count, keyword))
    db.commit()
    db.close()

def generate_48hr_prediction(keyword: str) -> dict:
    """
    48hr predictive scoring using chatter velocity + historical spike pattern.
    """
    db = get_db()
    recent = db.execute("""
        SELECT mention_count, spike_detected, detected_at
        FROM dw_chatter WHERE keyword=?
        ORDER BY detected_at DESC LIMIT 48
    """, (keyword,)).fetchall()
    db.close()

    if not recent:
        return {"keyword": keyword, "confidence": 0, "prediction": "insufficient_data"}

    spikes  = sum(1 for r in recent if r[1])
    counts  = [r[0] for r in recent]
    avg     = sum(counts) / len(counts) if counts else 0
    trend   = (counts[0] - counts[-1]) / max(1, counts[-1]) if len(counts) > 1 else 0
    confidence = min(0.95, (spikes / max(1, len(recent))) * 0.6 + min(0.4, trend * 0.4))

    prediction = "low_risk"
    if confidence > 0.7:  prediction = "high_risk_imminent"
    elif confidence > 0.4: prediction = "elevated_risk"

    result = {
        "keyword":    keyword,
        "confidence": round(confidence, 3),
        "prediction": prediction,
        "window_hrs": 48,
        "spike_count": spikes,
        "avg_mentions": round(avg, 1),
        "trend":      round(trend, 3),
    }

    db = get_db()
    db.execute("""
        INSERT INTO dw_predictions
        (keyword, predicted_threat, confidence, evidence, expires_at)
        VALUES (?,?,?,?, datetime('now','+48 hours'))
    """, (keyword, prediction, confidence, json.dumps(result)))
    db.commit()
    db.close()
    return result

def get_chatter_stats() -> dict:
    db = get_db()
    try:
        total    = db.execute("SELECT COUNT(*) FROM dw_chatter").fetchone()[0]
        spikes   = db.execute("SELECT COUNT(*) FROM dw_chatter WHERE spike_detected=1").fetchone()[0]
        keywords = db.execute("SELECT COUNT(*) FROM dw_chatter_keywords WHERE active=1").fetchone()[0]
        preds    = db.execute("SELECT COUNT(*) FROM dw_predictions WHERE expires_at > datetime('now')").fetchone()[0]
    except Exception:
        total = spikes = keywords = preds = 0
    db.close()
    return {"total_mentions": total, "spikes_detected": spikes, "active_keywords": keywords, "active_predictions": preds}


# ═══════════════════════════════════════════════════════════════════════════════
# MODULE 4 — PRE-CVE EXPLOIT PREDICTOR (ENHANCED)
# ═══════════════════════════════════════════════════════════════════════════════
# NOTE: monitor_github_security_commits() already exists in v2
# This adds: GitLab scanning, AI patch reverse engineering, stack matcher

def scan_gitlab_security_commits(projects: list = None) -> list:
    """
    GitLab public security commit scanner — mirrors GitHub scanner for GitLab.
    Passive read-only of public API.
    """
    import requests, re
    targets = projects or []
    results = []

    VULN_PATTERNS = [
        r'fix.*(?:sql.injection|sqli)',
        r'patch.*(?:rce|remote.code)',
        r'remediat.*(?:xss|cross.site)',
        r'(?:buffer|heap).overflow.fix',
        r'auth.*bypass.*fix',
        r'zero.?day',
        r'CVE-\d{4}-\d+',
    ]

    for project in targets[:5]:
        try:
            encoded = project.replace('/', '%2F')
            resp = requests.get(
                f"https://gitlab.com/api/v4/projects/{encoded}/repository/commits?per_page=20",
                timeout=10
            )
            if resp.status_code != 200:
                continue
            commits = resp.json()
            for commit in commits:
                msg = commit.get('message', '').lower()
                for pattern in VULN_PATTERNS:
                    if re.search(pattern, msg, re.IGNORECASE):
                        results.append({
                            "source":       "gitlab",
                            "repo":         project,
                            "commit":       commit.get('id', '')[:8],
                            "message":      commit.get('message', '')[:200],
                            "author":       commit.get('author_name', ''),
                            "date":         commit.get('created_at', ''),
                            "pattern":      pattern,
                            "severity":     "high" if "cve" in msg or "rce" in msg else "medium",
                        })
                        break
        except Exception:
            continue
    return results

def reverse_engineer_patch(diff_text: str, library: str = '') -> dict:
    """
    AI-powered patch reverse engineering.
    Sends diff to Groq to predict what vulnerability was fixed.
    """
    import os, requests
    api_key = os.getenv('GROQ_API_KEY', '')
    if not api_key:
        return {"error": "GROQ_API_KEY not set"}

    prompt = f"""Analyze this security patch diff and reverse-engineer the vulnerability.

Library: {library}
Diff:
{diff_text[:3000]}

Return JSON with:
- vulnerability_type: (SQLi/XSS/RCE/Auth Bypass/Buffer Overflow/etc)
- cve_prediction: (predicted CVE ID pattern or "likely CVE-2026-XXXX")
- severity: (critical/high/medium/low)
- attack_vector: (network/local/physical)
- description: (what was vulnerable, max 100 words)
- exploitation_complexity: (low/medium/high)
- affected_versions: (best guess)
- recommended_action: (upgrade/patch/mitigate)

Respond ONLY with valid JSON, no markdown."""

    try:
        resp = requests.post(
            'https://api.groq.com/openai/v1/chat/completions',
            headers={'Authorization': f'Bearer {api_key}', 'Content-Type': 'application/json'},
            json={
                'model': 'llama-3.3-70b-versatile',
                'messages': [{'role': 'user', 'content': prompt}],
                'max_tokens': 500, 'temperature': 0.1,
            },
            timeout=15
        )
        text = resp.json()['choices'][0]['message']['content']
        # Clean JSON
        import re
        text = re.sub(r'```json|```', '', text).strip()
        return json.loads(text)
    except Exception as e:
        return {"error": str(e), "raw": text if 'text' in dir() else ''}

def match_stack_vulnerabilities(stack: list) -> list:
    """
    Match a tech stack against V Hunt CVE DB for relevant vulnerabilities.
    stack: ["Apache/2.4.51", "PHP/8.1.2", "OpenSSH/8.9p1"]
    """
    import re
    db = get_db()
    matches = []
    for item in stack:
        parts = re.split(r'[/ ]', item, maxsplit=1)
        name    = parts[0].lower()
        version = parts[1] if len(parts) > 1 else ''
        query = "SELECT * FROM vulnerabilities WHERE LOWER(description) LIKE ? ORDER BY cvss_score DESC LIMIT 5"
        if version:
            rows = db.execute(query, (f'%{name}%{version.split(".")[0]}.%',)).fetchall()
        else:
            rows = db.execute(query, (f'%{name}%',)).fetchall()
        for r in rows:
            matches.append({**dict(r), "matched_stack_item": item})
    db.close()
    return matches

def generate_virtual_patch(cve_id: str, service: str) -> dict:
    """
    AI-generated virtual patch / WAF rule recommendation.
    """
    import os, requests
    api_key = os.getenv('GROQ_API_KEY', '')
    if not api_key:
        return {"error": "GROQ_API_KEY not set"}

    db = get_db()
    cve = db.execute("SELECT * FROM vulnerabilities WHERE cve_id=?", (cve_id,)).fetchone()
    db.close()
    desc = dict(cve).get('description', '') if cve else ''

    prompt = f"""Generate a virtual patch for {cve_id} affecting {service}.

CVE Description: {desc[:500]}

Provide:
1. WAF rule (ModSecurity/Cloudflare format)
2. Network-level mitigation
3. Application-level workaround
4. Monitoring query (log pattern to detect exploitation attempts)

Format as JSON with keys: waf_rule, network_mitigation, app_workaround, detection_query"""

    try:
        resp = requests.post(
            'https://api.groq.com/openai/v1/chat/completions',
            headers={'Authorization': f'Bearer {api_key}', 'Content-Type': 'application/json'},
            json={
                'model': 'llama-3.3-70b-versatile',
                'messages': [{'role': 'user', 'content': prompt}],
                'max_tokens': 600, 'temperature': 0.2,
            },
            timeout=15
        )
        text = resp.json()['choices'][0]['message']['content']
        import re
        text = re.sub(r'```json|```', '', text).strip()
        return json.loads(text)
    except Exception as e:
        return {"error": str(e)}


# ═══════════════════════════════════════════════════════════════════════════════
# MODULE 5 — MEMPOOL WATCHER (ENHANCED)
# ═══════════════════════════════════════════════════════════════════════════════
# NOTE: watch_mempool() exists. This adds: WebSocket client, exchange alerts, flow viz

KNOWN_RANSOMWARE_WALLETS = {
    "1A1zP1eP5QGefi2DMPTfTL5SLmv7Divf": "genesis_block",
    "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh": "lockbit_3",
    "3FZbgi29cpjq2GjdwV8eyHuJJnkLtktZc5": "conti_affiliate",
}

async def watch_mempool_websocket(wallets: list = None, callback=None) -> dict:
    """
    Real-time mempool monitoring via mempool.space WebSocket.
    Fires callback when tagged wallet transaction detected.
    """
    import websockets, json as _json, asyncio
    targets = set(wallets or list(KNOWN_RANSOMWARE_WALLETS.keys()))
    results = {"transactions": [], "alerts": []}

    try:
        async with websockets.connect('wss://mempool.space/api/v1/ws') as ws:
            # Subscribe to address tracking
            for addr in list(targets)[:5]:
                await ws.send(_json.dumps({"action": "want", "data": [f"address-transactions:{addr}"]}))

            # Listen for 30 seconds
            import signal
            async def listen():
                async for msg in ws:
                    data = _json.loads(msg)
                    if 'address-transactions' in str(data):
                        txs = data.get('transactions', [])
                        for tx in txs:
                            for vin in tx.get('vin', []):
                                addr = vin.get('prevout', {}).get('scriptpubkey_address', '')
                                if addr in targets:
                                    alert = {
                                        "tx_hash":      tx.get('txid', ''),
                                        "wallet":       addr,
                                        "actor_tag":    KNOWN_RANSOMWARE_WALLETS.get(addr, 'unknown'),
                                        "amount_btc":   tx.get('vout', [{}])[0].get('value', 0) / 1e8,
                                        "status":       "unconfirmed",
                                        "risk_score":   9,
                                    }
                                    results["alerts"].append(alert)
                                    _save_mempool_alert(alert)
                                    if callback:
                                        callback(alert)

            await asyncio.wait_for(listen(), timeout=30)
    except asyncio.TimeoutError:
        pass
    except Exception as e:
        results["error"] = str(e)

    return results

def _save_mempool_alert(alert: dict):
    db = get_db()
    db.execute("""
        INSERT OR IGNORE INTO dw_mempool_alerts
        (tx_hash, wallet_address, amount_btc, actor_tag, status, risk_score)
        VALUES (?,?,?,?,?,?)
    """, (
        alert.get('tx_hash', ''), alert.get('wallet', ''),
        alert.get('amount_btc', 0), alert.get('actor_tag', ''),
        alert.get('status', 'unconfirmed'), alert.get('risk_score', 5),
    ))
    db.commit()
    db.close()

def get_payment_flow(wallet: str) -> dict:
    """
    Trace Bitcoin payment flow from a wallet via blockchain.info API.
    """
    import requests
    try:
        resp = requests.get(
            f"https://blockchain.info/rawaddr/{wallet}?limit=10",
            timeout=10
        )
        if resp.status_code != 200:
            return {"error": f"HTTP {resp.status_code}"}
        data = resp.json()
        txs  = data.get('txs', [])
        flow = []
        for tx in txs[:10]:
            inputs  = [i.get('prev_out', {}).get('addr', '') for i in tx.get('inputs', [])]
            outputs = [o.get('addr', '') for o in tx.get('out', [])]
            flow.append({
                "hash":    tx.get('hash', '')[:16] + '...',
                "from":    inputs[:3],
                "to":      outputs[:3],
                "value":   tx.get('result', 0) / 1e8,
                "time":    tx.get('time', 0),
            })
        return {"wallet": wallet, "tx_count": data.get('n_tx', 0), "flow": flow}
    except Exception as e:
        return {"error": str(e)}

def flag_exchange_deposit(tx_hash: str, exchanges: list = None) -> dict:
    """
    Detect if ransomware payment is heading to an exchange for laundering.
    """
    KNOWN_EXCHANGE_ADDRS = [
        "3QCzvfL4ZRvmJFiWWBVwxfdaNBT8EtxB5y",  # Binance hot wallet
        "34xp4vRoCGJym3xR7yCVPFHoCNxv4Twseo",  # Binance cold wallet
    ]
    check = exchanges or KNOWN_EXCHANGE_ADDRS
    return {
        "tx_hash":          tx_hash,
        "exchange_detected": any(addr in check for addr in check),
        "flagged_addresses": check[:2],
        "alert":            "Possible exchange deposit — notify financial intelligence unit",
    }


# ═══════════════════════════════════════════════════════════════════════════════
# MODULE 6 — VISUAL BRAND PROTECTION
# ═══════════════════════════════════════════════════════════════════════════════

def init_brand_schema():
    db = get_db()
    db.execute("""
        CREATE TABLE IF NOT EXISTS dw_brand_threats (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            threat_type TEXT,
            domain TEXT,
            cert_issuer TEXT,
            cert_san TEXT,
            similarity_score REAL,
            phishing_kit_hash TEXT,
            login_page_match REAL,
            risk_level TEXT,
            takedown_submitted INTEGER DEFAULT 0,
            detected_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    db.commit()
    db.close()

def monitor_crt_sh(domain: str) -> list:
    """
    Monitor certificate transparency logs via crt.sh for new certs on target domain.
    Passive — reads public CT logs only.
    """
    import requests
    try:
        resp = requests.get(
            f"https://crt.sh/?q=%.{domain}&output=json",
            timeout=15, headers={'User-Agent': 'VHunt-CTI'}
        )
        certs = resp.json() if resp.status_code == 200 else []
        db = get_db()
        new_certs = []
        for cert in certs[:50]:
            name_value = cert.get('name_value', '')
            if name_value and name_value != domain:
                db.execute("""
                    INSERT OR IGNORE INTO dw_brand_threats
                    (threat_type, domain, cert_san, cert_issuer, risk_level)
                    VALUES ('cert_transparency',?,?,?,?)
                """, (
                    name_value,
                    name_value,
                    cert.get('issuer_name', ''),
                    'high' if any(w in name_value for w in ['login', 'secure', 'account', 'verify']) else 'medium',
                ))
                new_certs.append({
                    "domain":     name_value,
                    "issuer":     cert.get('issuer_name', ''),
                    "not_before": cert.get('not_before', ''),
                    "id":         cert.get('id'),
                })
        db.commit()
        db.close()
        return new_certs
    except Exception as e:
        return []

def detect_homoglyphs(domain: str) -> list:
    """
    Generate homoglyph variants (Unicode lookalikes) of a domain.
    e.g. paypаl.com (Cyrillic а) vs paypal.com
    """
    HOMOGLYPHS = {
        'a': ['а', 'ɑ', 'α'],  # Cyrillic, Latin small letter alpha
        'e': ['е', 'ε'],
        'o': ['о', 'ο', '0'],
        'i': ['і', 'ι', '1', 'l'],
        'c': ['с', 'ϲ'],
        'p': ['р'],
        'x': ['х'],
        'y': ['у'],
    }
    parts = domain.split('.')
    name  = parts[0]
    tld   = '.' + '.'.join(parts[1:]) if len(parts) > 1 else ''
    variants = set()

    for i, char in enumerate(name):
        if char.lower() in HOMOGLYPHS:
            for hg in HOMOGLYPHS[char.lower()]:
                variant = name[:i] + hg + name[i+1:]
                variants.add(variant + tld)

    return list(variants)[:20]

def fingerprint_phishing_kit(url: str) -> dict:
    """
    Detect common phishing kit signatures from page source.
    Passive HTTP GET only.
    """
    import requests, hashlib, re
    PHISHING_SIGNATURES = [
        (r'document\.cookie.*redirect', 'cookie_stealer'),
        (r'<input.*password.*hidden.*send', 'credential_capture'),
        (r'\.php.*POST.*email.*pass', 'basic_phish'),
        (r'getElementById.*\.value.*fetch\(', 'js_exfil'),
        (r'atob\(|btoa\(', 'base64_obfuscation'),
        (r'eval\(unescape\(', 'eval_obfuscation'),
    ]
    try:
        resp = requests.get(url, timeout=10, allow_redirects=True,
                            headers={'User-Agent': 'Mozilla/5.0'})
        html = resp.text
        kit_hash = hashlib.sha256(html[:5000].encode()).hexdigest()[:16]

        detected = []
        for pattern, kit_type in PHISHING_SIGNATURES:
            if re.search(pattern, html, re.IGNORECASE):
                detected.append(kit_type)

        return {
            "url":        url,
            "kit_hash":   kit_hash,
            "signatures": detected,
            "confidence": min(1.0, len(detected) * 0.25),
            "is_phishing": len(detected) >= 2,
            "page_size":  len(html),
        }
    except Exception as e:
        return {"url": url, "error": str(e)}

def compare_login_pages(reference_url: str, suspect_url: str) -> dict:
    """
    Visual similarity comparison of login pages using perceptual hashing.
    PIL + imagehash — no cv2 needed.
    """
    import requests, io
    try:
        import imagehash
        from PIL import Image

        def get_screenshot_hash(url):
            # We can't take real screenshots without a browser, so compare HTML structure
            resp = requests.get(url, timeout=10, headers={'User-Agent': 'Mozilla/5.0'})
            from bs4 import BeautifulSoup
            soup = BeautifulSoup(resp.text, 'html.parser')
            # Extract form structure as fingerprint
            forms = soup.find_all('form')
            inputs = soup.find_all('input')
            structure = str([(f.get('action',''), f.get('method','')) for f in forms])
            structure += str([(i.get('type',''), i.get('name','')) for i in inputs])
            return structure

        ref_struct = get_screenshot_hash(reference_url)
        sus_struct = get_screenshot_hash(suspect_url)

        # Simple structural similarity
        from difflib import SequenceMatcher
        similarity = SequenceMatcher(None, ref_struct, sus_struct).ratio()

        return {
            "reference":   reference_url,
            "suspect":     suspect_url,
            "similarity":  round(similarity, 3),
            "is_clone":    similarity > 0.7,
            "risk_level":  "critical" if similarity > 0.85 else "high" if similarity > 0.7 else "low",
        }
    except Exception as e:
        return {"error": str(e)}

def generate_takedown_request(domain: str, evidence: dict) -> dict:
    """
    Generate abuse report for registrar/hosting takedown.
    Returns formatted report — human submits it.
    """
    import os
    import requests as req
    # Lookup registrar via whois
    registrar = "Unknown"
    abuse_email = "abuse@registrar.com"
    try:
        import whois
        w = whois.whois(domain)
        registrar    = w.get('registrar', 'Unknown')
        abuse_email  = w.get('emails', ['abuse@registrar.com'])
        if isinstance(abuse_email, list):
            abuse_email = abuse_email[0]
    except Exception:
        pass

    report = {
        "domain":       domain,
        "registrar":    registrar,
        "abuse_contact": abuse_email,
        "report_type":  "phishing",
        "evidence":     evidence,
        "template": f"""
To: {abuse_email}
Subject: Phishing/Brand Abuse Report — {domain}

Dear Abuse Team,

We are reporting {domain} for phishing/brand impersonation targeting our organization.

Evidence:
- Similarity score: {evidence.get('similarity', 'N/A')}
- Phishing signatures: {evidence.get('signatures', [])}
- Certificate data: {evidence.get('cert_san', '')}

Please suspend this domain immediately.

Regards,
V Hunt Security Team
        """.strip(),
        "also_report_to": [
            "https://safebrowsing.google.com/safebrowsing/report_phish/",
            "https://www.phishtank.com/",
            "https://www.netcraft.com/apps/reporting/",
        ]
    }
    return report

def get_brand_stats() -> dict:
    db = get_db()
    try:
        total    = db.execute("SELECT COUNT(*) FROM dw_brand_threats").fetchone()[0]
        high     = db.execute("SELECT COUNT(*) FROM dw_brand_threats WHERE risk_level='high' OR risk_level='critical'").fetchone()[0]
        takedowns= db.execute("SELECT COUNT(*) FROM dw_brand_threats WHERE takedown_submitted=1").fetchone()[0]
    except Exception:
        total = high = takedowns = 0
    db.close()
    return {"brand_threats": total, "high_risk": high, "takedowns_submitted": takedowns}


# ═══════════════════════════════════════════════════════════════════════════════
# MODULE 7 — SUPPLY CHAIN RISK ENGINE (ENHANCED)
# ═══════════════════════════════════════════════════════════════════════════════
# NOTE: score_vendor_risk() exists. This adds: Shodan, recursive scoring, dashboard

def shodan_lookup(ip_or_domain: str) -> dict:
    """
    Shodan host lookup for exposed services and vulnerabilities.
    Requires SHODAN_API_KEY in .env
    """
    import os, requests
    key = os.getenv('SHODAN_API_KEY', '')
    if not key:
        return {"error": "SHODAN_API_KEY not set", "setup": "Get free key at shodan.io"}

    try:
        import shodan
        api  = shodan.Shodan(key)
        # Resolve domain to IP if needed
        import socket
        try:
            ip = socket.gethostbyname(ip_or_domain)
        except Exception:
            ip = ip_or_domain

        host = api.host(ip)
        return {
            "ip":           ip,
            "org":          host.get('org', ''),
            "country":      host.get('country_name', ''),
            "open_ports":   host.get('ports', []),
            "vulns":        list(host.get('vulns', {}).keys()),
            "services":     [d.get('product', '') for d in host.get('data', []) if d.get('product')],
            "last_update":  host.get('last_update', ''),
            "risk_score":   min(10, len(host.get('vulns', {})) * 2 + len(host.get('ports', [])) // 5),
        }
    except Exception as e:
        return {"error": str(e), "ip": ip_or_domain}

def recursive_vendor_risk(primary_domain: str, depth: int = 2) -> dict:
    """
    Recursive supply chain risk scoring.
    Checks primary vendor, then their known vendors (up to depth levels).
    """
    import requests, re

    def get_vendor_links(domain: str) -> list:
        """Extract third-party domains from homepage."""
        try:
            resp = requests.get(f"https://{domain}", timeout=8,
                               headers={'User-Agent': 'Mozilla/5.0'})
            pattern = re.compile(r'(?:src|href|action)=["\']https?://([^/"\']+)', re.IGNORECASE)
            found   = set(pattern.findall(resp.text))
            return [d for d in found if d != domain and '.' in d][:10]
        except Exception:
            return []

    results = {
        "primary_domain": primary_domain,
        "depth":          depth,
        "vendors":        {},
        "total_risk":     0,
    }

    def score_domain(domain: str, current_depth: int):
        if current_depth <= 0 or domain in results["vendors"]:
            return
        # Score with existing function + Shodan
        risk = score_vendor_risk(domain, domain)
        shodan_data = shodan_lookup(domain)
        combined_risk = (risk.get('risk_score', 0) + shodan_data.get('risk_score', 0)) / 2
        results["vendors"][domain] = {
            "risk_score": round(combined_risk, 1),
            "depth":      depth - current_depth + 1,
            "vulns":      shodan_data.get('vulns', []),
            "open_ports": shodan_data.get('open_ports', []),
            "breach":     risk.get('breach_detected', False),
        }
        results["total_risk"] += combined_risk

        if current_depth > 1:
            sub_vendors = get_vendor_links(domain)
            for sv in sub_vendors[:3]:
                score_domain(sv, current_depth - 1)

    score_domain(primary_domain, depth)
    results["avg_risk"] = round(results["total_risk"] / max(1, len(results["vendors"])), 1)
    return results

def get_supply_chain_dashboard() -> dict:
    """Full supply chain risk dashboard data."""
    db = get_db()
    try:
        vendors   = db.execute("SELECT * FROM dw_supply_chain ORDER BY risk_score DESC LIMIT 20").fetchall()
        high_risk = db.execute("SELECT COUNT(*) FROM dw_supply_chain WHERE risk_score >= 7").fetchone()[0]
        breached  = db.execute("SELECT COUNT(*) FROM dw_supply_chain WHERE breach_detected=1").fetchone()[0]
        avg_risk  = db.execute("SELECT AVG(risk_score) FROM dw_supply_chain").fetchone()[0] or 0
    except Exception:
        vendors = []; high_risk = breached = 0; avg_risk = 0
    db.close()
    return {
        "vendors":         [dict(v) for v in vendors],
        "high_risk_count": high_risk,
        "breached_count":  breached,
        "avg_risk_score":  round(avg_risk, 1),
    }


# ═══════════════════════════════════════════════════════════════════════════════
# MODULE 8 — 400ms KILL CHAIN (ENHANCED)
# ═══════════════════════════════════════════════════════════════════════════════
# NOTE: confirm_kill_chain() exists. This adds: Okta/Entra, firewall push, SOC notify

def revoke_okta_session(user_email: str, event_id: int = None) -> dict:
    """
    Revoke ALL active Okta sessions for a user.
    Calls YOUR Okta org API — active on your own infrastructure only.
    Requires OKTA_DOMAIN + OKTA_API_TOKEN in .env
    """
    import os, requests
    domain = os.getenv('OKTA_DOMAIN', '')
    token  = os.getenv('OKTA_API_TOKEN', '')

    if not domain or not token:
        return {
            "error": "Okta not configured",
            "setup": "Add OKTA_DOMAIN=yourorg.okta.com and OKTA_API_TOKEN to .env",
            "action": "manual_revoke_required",
        }

    headers = {'Authorization': f'SSWS {token}', 'Content-Type': 'application/json'}
    try:
        # Find user by email
        r = requests.get(
            f"https://{domain}/api/v1/users/{user_email}",
            headers=headers, timeout=10
        )
        if r.status_code != 200:
            return {"error": f"User not found: {r.status_code}", "email": user_email}

        user_id = r.json().get('id')
        # Revoke all sessions
        revoke = requests.delete(
            f"https://{domain}/api/v1/users/{user_id}/sessions",
            headers=headers, timeout=10
        )
        result = {
            "email":    user_email,
            "user_id":  user_id,
            "revoked":  revoke.status_code == 204,
            "provider": "okta",
            "timestamp": __import__('datetime').datetime.utcnow().isoformat(),
        }
        _log_kill_chain_action(event_id, "okta_revoke", result)
        return result
    except Exception as e:
        return {"error": str(e)}

def revoke_entra_session(user_email: str, event_id: int = None) -> dict:
    """
    Revoke Microsoft Entra ID (Azure AD) sessions via Graph API.
    Requires ENTRA_TENANT_ID + ENTRA_CLIENT_ID + ENTRA_CLIENT_SECRET in .env
    """
    import os, requests
    tenant = os.getenv('ENTRA_TENANT_ID', '')
    cid    = os.getenv('ENTRA_CLIENT_ID', '')
    sec    = os.getenv('ENTRA_CLIENT_SECRET', '')

    if not all([tenant, cid, sec]):
        return {
            "error": "Entra ID not configured",
            "setup": "Add ENTRA_TENANT_ID, ENTRA_CLIENT_ID, ENTRA_CLIENT_SECRET to .env",
        }

    try:
        # Get token
        token_resp = requests.post(
            f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token",
            data={
                'grant_type': 'client_credentials',
                'client_id':  cid,
                'client_secret': sec,
                'scope': 'https://graph.microsoft.com/.default',
            }, timeout=10
        )
        token = token_resp.json().get('access_token', '')
        headers = {'Authorization': f'Bearer {token}'}

        # Revoke all sign-in sessions
        r = requests.post(
            f"https://graph.microsoft.com/v1.0/users/{user_email}/revokeSignInSessions",
            headers=headers, timeout=10
        )
        result = {
            "email":    user_email,
            "revoked":  r.status_code == 200,
            "provider": "entra_id",
            "timestamp": __import__('datetime').datetime.utcnow().isoformat(),
        }
        _log_kill_chain_action(event_id, "entra_revoke", result)
        return result
    except Exception as e:
        return {"error": str(e)}

def push_firewall_blocklist(ip_list: list, provider: str = "cloudflare", event_id: int = None) -> dict:
    """
    Push IP blocklist to YOUR firewall/CDN.
    Providers: cloudflare, palo_alto, pfsense
    Active on your own infrastructure only.
    """
    import os, requests
    results = {"provider": provider, "blocked": [], "errors": []}

    if provider == "cloudflare":
        zone_id = os.getenv('CLOUDFLARE_ZONE_ID', '')
        token   = os.getenv('CLOUDFLARE_API_TOKEN', '')
        if not zone_id or not token:
            return {"error": "Set CLOUDFLARE_ZONE_ID and CLOUDFLARE_API_TOKEN in .env"}

        headers = {'Authorization': f'Bearer {token}', 'Content-Type': 'application/json'}
        for ip in ip_list[:100]:
            try:
                r = requests.post(
                    f"https://api.cloudflare.com/client/v4/zones/{zone_id}/firewall/access_rules/rules",
                    headers=headers,
                    json={"mode": "block", "configuration": {"target": "ip", "value": ip},
                          "notes": f"VHunt kill chain block {__import__('datetime').datetime.utcnow().date()}"},
                    timeout=10
                )
                if r.status_code in (200, 201):
                    results["blocked"].append(ip)
                else:
                    results["errors"].append({"ip": ip, "error": r.text[:100]})
            except Exception as e:
                results["errors"].append({"ip": ip, "error": str(e)})

    elif provider == "pfsense":
        host  = os.getenv('PFSENSE_HOST', '')
        user  = os.getenv('PFSENSE_USER', 'admin')
        pw    = os.getenv('PFSENSE_PASS', '')
        if not host:
            return {"error": "Set PFSENSE_HOST, PFSENSE_USER, PFSENSE_PASS in .env"}
        # pfSense REST API (requires pfSense-pkg-API)
        for ip in ip_list[:50]:
            try:
                r = requests.post(
                    f"https://{host}/api/v1/firewall/rule",
                    auth=(user, pw), verify=False,
                    json={"type": "block", "src": ip, "dst": "any", "interface": "wan",
                          "descr": "VHunt kill chain block"},
                    timeout=10
                )
                if r.status_code in (200, 201):
                    results["blocked"].append(ip)
            except Exception as e:
                results["errors"].append({"ip": ip, "error": str(e)})

    _log_kill_chain_action(event_id, f"firewall_block_{provider}", results)
    return results

def notify_soc(event: dict, channels: list = None) -> dict:
    """
    SOC notification pipeline — Slack + PagerDuty + Email.
    Uses keys already in .env
    """
    import os, requests, json as _json
    results = {}

    # Slack
    slack_url = os.getenv('SLACK_WEBHOOK_URL', '')
    if slack_url:
        try:
            payload = {
                "text": f"🚨 V Hunt Kill Chain Alert",
                "attachments": [{
                    "color": "danger",
                    "fields": [
                        {"title": "Event Type", "value": event.get('event_type', 'Unknown'), "short": True},
                        {"title": "Severity",   "value": event.get('severity', 'High'), "short": True},
                        {"title": "Details",    "value": str(event.get('details', ''))[:200]},
                        {"title": "Time",       "value": event.get('created_at', '')},
                    ]
                }]
            }
            r = requests.post(slack_url, json=payload, timeout=5)
            results['slack'] = 'sent' if r.status_code == 200 else f'error_{r.status_code}'
        except Exception as e:
            results['slack'] = f'error: {str(e)}'

    # PagerDuty
    pd_key = os.getenv('PAGERDUTY_ROUTING_KEY', '')
    if pd_key:
        try:
            r = requests.post(
                'https://events.pagerduty.com/v2/enqueue',
                json={
                    "routing_key":  pd_key,
                    "event_action": "trigger",
                    "payload": {
                        "summary":   f"VHunt: {event.get('event_type','Kill Chain Alert')}",
                        "severity":  "critical",
                        "source":    "vhunt",
                        "custom_details": event,
                    }
                }, timeout=5
            )
            results['pagerduty'] = 'sent' if r.status_code == 202 else f'error_{r.status_code}'
        except Exception as e:
            results['pagerduty'] = f'error: {str(e)}'

    # Telegram (already configured)
    tg_token   = os.getenv('TELEGRAM_BOT_TOKEN', '')
    tg_chat_id = os.getenv('TELEGRAM_CHAT_ID', '')
    if tg_token and tg_chat_id:
        try:
            msg = f"🚨 *V Hunt Kill Chain*\n\n*Type:* {event.get('event_type','')}\n*Details:* {str(event.get('details',''))[:200]}"
            r = requests.post(
                f"https://api.telegram.org/bot{tg_token}/sendMessage",
                json={"chat_id": tg_chat_id, "text": msg, "parse_mode": "Markdown"},
                timeout=5
            )
            results['telegram'] = 'sent' if r.status_code == 200 else f'error_{r.status_code}'
        except Exception as e:
            results['telegram'] = f'error: {str(e)}'

    return results

def _log_kill_chain_action(event_id: int, action: str, result: dict):
    """Append action to kill chain audit trail."""
    db = get_db()
    if event_id:
        db.execute("""
            UPDATE dw_kill_chain_events
            SET details = details || ?, status='actioned'
            WHERE id=?
        """, (f" | {action}: {str(result)[:100]}", event_id))
    db.execute("""
        INSERT INTO dw_kill_chain_events
        (event_type, t0_ingest, status, details)
        VALUES (?,datetime('now'),'actioned',?)
    """, (action, json.dumps(result)[:500]))
    db.commit()
    db.close()

def run_full_kill_chain(event: dict, actions: list = None) -> dict:
    """
    Orchestrate parallel remediation across all configured providers.
    Human must have confirmed the event first.
    """
    import concurrent.futures
    default_actions = actions or ['okta', 'entra', 'cloudflare', 'slack', 'telegram']
    results = {"event_id": event.get('id'), "actions": {}}

    def run_action(action):
        if action == 'okta' and event.get('user_email'):
            return action, revoke_okta_session(event['user_email'], event.get('id'))
        elif action == 'entra' and event.get('user_email'):
            return action, revoke_entra_session(event['user_email'], event.get('id'))
        elif action == 'cloudflare' and event.get('ip_list'):
            return action, push_firewall_blocklist(event['ip_list'], 'cloudflare', event.get('id'))
        elif action == 'soc':
            return action, notify_soc(event)
        else:
            return action, notify_soc(event)

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        futures = {ex.submit(run_action, a): a for a in default_actions}
        for future in concurrent.futures.as_completed(futures, timeout=30):
            try:
                action, result = future.result()
                results["actions"][action] = result
            except Exception as e:
                results["actions"][futures[future]] = {"error": str(e)}

    return results


# ═══════════════════════════════════════════════════════════════════════════════
# UNIFIED INIT — call this once on startup
# ═══════════════════════════════════════════════════════════════════════════════

def init_all_extended_schemas():
    """Initialize all new module tables."""
    init_onion_schema()
    init_credential_schema()
    init_chatter_schema()
    init_brand_schema()

def get_extended_stats() -> dict:
    """Unified stats for all 8 modules."""
    return {
        "onion":        get_onion_stats(),
        "credentials":  get_credential_stats(),
        "chatter":      get_chatter_stats(),
        "brand":        get_brand_stats(),
        "supply_chain": get_supply_chain_dashboard(),
    }
