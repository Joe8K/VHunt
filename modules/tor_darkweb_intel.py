"""
V Hunt — Multi-Source Dark Web Intelligence
Sources:
- api.ransomware.live (live victims + groups) 
- ransomwatch GitHub (16K+ historical victims)
- Ahmia Tor search engine
- DarkFeed.io (threat intel)
- CISA KEV (actively exploited CVEs)
- OTX AlienVault
- XSS.is / Exploit.in (via Ahmia search)
- BreachForums signals (via Ahmia)
Updates: every 15 minutes
"""
import requests, sqlite3, json, time, threading, random, re, hashlib, urllib.request
from datetime import datetime, timezone, timedelta
from bs4 import BeautifulSoup

DB  = "/opt/vhunt/data/vhunt.db"
TOR = "socks5h://127.0.0.1:9050"

RANSOMWATCH_POSTS  = "https://raw.githubusercontent.com/joshhighet/ransomwatch/main/posts.json"
RANSOMWATCH_GROUPS = "https://raw.githubusercontent.com/joshhighet/ransomwatch/main/groups.json"
RANSOMWARE_LIVE_VICTIMS = "https://api.ransomware.live/recentvictims"
RANSOMWARE_LIVE_GROUPS  = "https://api.ransomware.live/groups"

_status = {
    "running": False,
    "last_run": None,
    "tor_connected": False,
    "tor_ip": None,
    "sites_checked": 0,
    "victims_found": 0,
    "hits_found": 0,
    "new_this_cycle": 0,
    "sources_active": [],
    "errors": [],
    "live_feed": [],
}

def get_db():
    conn = sqlite3.connect(DB, timeout=30)
    conn.row_factory = sqlite3.Row
    return conn

def _now():
    return datetime.now(timezone.utc).isoformat()

def tor_session():
    s = requests.Session()
    s.proxies = {"http": TOR, "https": TOR}
    s.headers.update({
        "User-Agent": random.choice([
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:124.0) Gecko/20100101 Firefox/124.0",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/122.0.0.0 Safari/537.36",
            "Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/115.0",
        ]),
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.5",
    })
    return s

def clearnet_session():
    s = requests.Session()
    s.headers.update({
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; rv:109.0) Gecko/20100101 Firefox/115.0",
        "Accept": "application/json, text/html, */*",
    })
    return s

# ── DB Schema ──────────────────────────────────────────────────────────────────
def init_tor_schema():
    conn = get_db()
    c = conn.cursor()
    c.executescript("""
        CREATE TABLE IF NOT EXISTS dw_tor_hits (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            site_name       TEXT NOT NULL,
            site_url        TEXT,
            site_type       TEXT NOT NULL,
            title           TEXT,
            content_snippet TEXT,
            keywords_found  TEXT DEFAULT '[]',
            victims         TEXT DEFAULT '[]',
            iocs_extracted  TEXT DEFAULT '[]',
            severity        TEXT DEFAULT 'HIGH',
            raw_hash        TEXT UNIQUE,
            ai_summary      TEXT,
            threat_actor    TEXT,
            created_at      TEXT DEFAULT CURRENT_TIMESTAMP,
            last_seen       TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS dw_ransomware_victims (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            group_name      TEXT NOT NULL,
            victim_name     TEXT NOT NULL,
            victim_sector   TEXT,
            victim_country  TEXT,
            published_at    TEXT,
            description     TEXT,
            data_size       TEXT,
            website         TEXT,
            source          TEXT DEFAULT 'ransomwatch',
            status          TEXT DEFAULT 'active',
            raw_hash        TEXT UNIQUE,
            created_at      TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS dw_live_feed (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            feed_type       TEXT NOT NULL,
            source          TEXT NOT NULL,
            title           TEXT NOT NULL,
            content         TEXT,
            severity        TEXT DEFAULT 'HIGH',
            keywords        TEXT DEFAULT '[]',
            url             TEXT,
            extra_data      TEXT DEFAULT '{}',
            created_at      TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS dw_tor_status (
            id              INTEGER PRIMARY KEY,
            is_connected    INTEGER DEFAULT 0,
            tor_ip          TEXT,
            last_check      TEXT,
            sites_online    INTEGER DEFAULT 0,
            sites_checked   INTEGER DEFAULT 0,
            total_hits      INTEGER DEFAULT 0,
            total_victims   INTEGER DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS dw_group_status (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            group_name      TEXT UNIQUE,
            onion_url       TEXT,
            is_online       INTEGER DEFAULT 0,
            victim_count    INTEGER DEFAULT 0,
            last_post       TEXT,
            meta            TEXT,
            source          TEXT DEFAULT 'ransomwatch',
            updated_at      TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS dw_threat_actors (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            name            TEXT UNIQUE,
            actor_type      TEXT,
            active_since    TEXT,
            last_active     TEXT,
            victim_count    INTEGER DEFAULT 0,
            description     TEXT,
            source          TEXT,
            created_at      TEXT DEFAULT CURRENT_TIMESTAMP
        );
    """)
    conn.commit()
    conn.close()

# ── Helpers ────────────────────────────────────────────────────────────────────
def check_tor():
    try:
        s = tor_session()
        r = s.get("https://check.torproject.org/api/ip", timeout=15)
        d = r.json()
        if d.get("IsTor"):
            _status["tor_connected"] = True
            _status["tor_ip"] = d.get("IP","")
            return True, d.get("IP","")
        return False, "Not Tor"
    except Exception as e:
        return False, str(e)

def extract_iocs(text):
    iocs = []
    for ip in re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', text):
        if not any(ip.startswith(p) for p in ['192.168','10.','172.','127.']):
            iocs.append({"type":"ip","value":ip})
    for h in re.findall(r'\b[a-fA-F0-9]{64}\b', text):
        iocs.append({"type":"sha256","value":h})
    for cve in re.findall(r'CVE-\d{4}-\d{4,7}', text, re.IGNORECASE):
        iocs.append({"type":"cve","value":cve.upper()})
    for dom in re.findall(r'\b[a-zA-Z0-9\-]{3,50}\.(?:onion|ru|cn|cc|su)\b', text):
        iocs.append({"type":"domain","value":dom})
    return iocs[:10]

def guess_sector(text):
    t = text.lower()
    m = {
        'Healthcare':['hospital','health','medical','pharma','clinic','nhs','dental'],
        'Finance & Banking':['bank','financ','insur','credit','invest','trading','fintech','payment'],
        'Government':['gov','ministry','department','police','army','navy','military','defense','federal'],
        'Energy & Utilities':['energy','oil','gas','power','electric','utility','pipeline','nuclear'],
        'Education':['university','school','college','academ','educat','student'],
        'Telecommunications':['telecom','network','carrier','isp','mobile','cellular','broadband'],
        'Manufacturing':['manufactur','factory','industrial','automotive','aerospace','production'],
        'Transportation':['transport','airline','airport','shipping','logistic','port','rail','freight'],
        'Legal':['law','legal','attorney','court','firm','solicitor'],
        'Retail & E-commerce':['retail','shop','store','ecommerce','supermarket','mall'],
        'Technology':['tech','software','cloud','saas','startup','cyber','it services'],
        'Construction':['construct','engineer','architect','real estate','building'],
        'Food & Agriculture':['food','agri','farm','restaurant','beverage'],
        'Media':['media','news','broadcast','publishing','entertainment'],
    }
    for sector, keywords in m.items():
        if any(k in t for k in keywords):
            return sector
    return 'Unknown'

def guess_country(text):
    t = text.lower()
    countries = {
        'United States':['usa','united states','american','u.s.'],
        'United Kingdom':['uk','united kingdom','british','england','scotland'],
        'Germany':['germany','german','deutschland'],
        'France':['france','french'],
        'India':['india','indian'],
        'Australia':['australia','australian'],
        'Canada':['canada','canadian'],
        'Brazil':['brazil','brazilian'],
        'Italy':['italy','italian'],
        'Japan':['japan','japanese'],
        'Spain':['spain','spanish'],
        'Netherlands':['netherlands','dutch'],
        'Israel':['israel','israeli'],
        'UAE':['uae','emirates','dubai'],
        'South Korea':['korea','korean'],
        'Mexico':['mexico','mexican'],
        'Singapore':['singapore'],
        'Russia':['russia','russian'],
    }
    for country, keywords in countries.items():
        if any(k in t for k in keywords):
            return country
    return ''

# ── SOURCE 1: Ransomware.live API ─────────────────────────────────────────────
def fetch_ransomware_live():
    """Fetch real-time victims from ransomware.live API."""
    new_victims = 0
    try:
        s = clearnet_session()
        headers = {
            'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/115.0',
            'Accept': 'application/json',
            'Accept-Language': 'en-US,en;q=0.5',
            'Referer': 'https://www.ransomware.live/',
            'X-Requested-With': 'XMLHttpRequest',
        }
        r = s.get(RANSOMWARE_LIVE_VICTIMS, timeout=20, headers=headers, allow_redirects=True)
        if r.status_code != 200:
            print(f"[TorDW] Ransomware.live: HTTP {r.status_code}")
            return 0
        if r.text.strip().startswith('<'):
            print(f"[TorDW] Ransomware.live: blocked, got HTML")
            return 0
        victims = r.json()
        if not isinstance(victims, list):
            return 0
        print(f"[TorDW] Ransomware.live: {len(victims)} recent victims")
        conn = get_db()
        c = conn.cursor()
        for v in victims:
            name = v.get('post_title','') or v.get('victim','') or v.get('name','') or ''
            group = v.get('group_name','') or v.get('group','') or v.get('gang','') or ''
            country = v.get('country','') or guess_country(name)
            sector = v.get('activity','') or v.get('sector','') or guess_sector(name)
            discovered = str(v.get('published','') or v.get('attackdate','') or v.get('discovered','') or _now())[:10]
            desc = v.get('description','') or ''
            website = str(v.get('website','') or v.get('domain','') or '')[:100]
            raw_hash = hashlib.md5(f"rl2:{group}:{name}:{discovered}".encode()).hexdigest()
            try:
                c.execute("""INSERT OR IGNORE INTO dw_ransomware_victims
                    (group_name, victim_name, victim_sector, victim_country,
                     published_at, description, website, source, raw_hash, created_at)
                    VALUES (?,?,?,?,?,?,?,?,?,?)""", (
                    group, name, sector, country,
                    str(discovered)[:10], desc[:300], website[:100],
                    'ransomware.live', raw_hash, _now()
                ))
                if c.rowcount > 0:
                    new_victims += 1
                    severity = 'CRITICAL' if sector in ['Healthcare','Government','Energy & Utilities','Finance & Banking','Critical Infrastructure'] else 'HIGH'
                    c.execute("""INSERT OR IGNORE INTO dw_live_feed
                        (feed_type, source, title, content, severity, keywords, url, extra_data)
                        VALUES (?,?,?,?,?,?,?,?)""", (
                        'ransomware_victim', 'ransomware.live',
                        f"[{group.upper()}] NEW VICTIM: {name}",
                        f"Group: {group} | Victim: {name} | Sector: {sector} | Country: {country} | {desc[:200]}",
                        severity,
                        json.dumps([group, 'ransomware', sector.lower()[:20]]),
                        website,
                        json.dumps({"group":group,"country":country,"sector":sector,"discovered":str(discovered)[:10]})
                    ))
                    # Feed to AI predictions
                    phash = hashlib.md5(f"rl2:{group}:{name}".encode()).hexdigest()[:16]
                    try:
                        c.execute("""INSERT OR IGNORE INTO predictions
                            (title, prediction_type, confidence, reasoning,
                             generated_at, ai_model, accuracy_status, prediction_hash,
                             risk_score, darkweb_signal, target_sectors, target_regions)
                            VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""", (
                            f"[CONFIRMED BREACH] {group.upper()}: {name[:80]}",
                            severity, 95,
                            f"LIVE DARK WEB INTELLIGENCE: {group} ransomware group has published {name} as confirmed victim on ransomware.live. Sector: {sector}. Country: {country}. {desc[:150]}",
                            _now(), 'ransomware.live', 'confirmed', phash, 95,
                            f"ransomware.live: {group} listed {name}",
                            json.dumps([sector]),
                            json.dumps([country] if country else [])
                        ))
                    except: pass
            except: pass
        conn.commit()
        conn.close()
        _status["sources_active"].append("ransomware.live")
        print(f"[TorDW] Ransomware.live: +{new_victims} new victims")
    except Exception as e:
        print(f"[TorDW] Ransomware.live error: {e}")
    return new_victims

def fetch_ransomware_live_groups():
    """Fetch active ransomware groups from ransomware.live."""
    try:
        s = clearnet_session()
        r = s.get(RANSOMWARE_LIVE_GROUPS, timeout=15)
        if r.status_code != 200: return 0
        groups = r.json()
        if not isinstance(groups, list): return 0
        conn = get_db()
        c = conn.cursor()
        for g in groups:
            name = g.get('name','') or g.get('group','')
            desc = g.get('description','') or ''
            victims = g.get('_victim_count', 0) or 0
            onion = ''
            for loc in g.get('locations',[]):
                if isinstance(loc, dict) and loc.get('fqdn'):
                    onion = f"http://{loc['fqdn']}"
                    break
            if not name: continue
            try:
                c.execute("""INSERT OR REPLACE INTO dw_group_status
                    (group_name, onion_url, victim_count, meta, source, updated_at)
                    VALUES (?,?,?,?,?,?)""", (
                    name, onion, victims, desc[:200], 'ransomware.live', _now()
                ))
                c.execute("""INSERT OR REPLACE INTO dw_threat_actors
                    (name, actor_type, victim_count, description, source, last_active)
                    VALUES (?,?,?,?,?,?)""", (
                    name, 'ransomware', victims, desc[:200], 'ransomware.live',
                    g.get('date','') or _now()[:10]
                ))
            except: pass
        conn.commit()
        conn.close()
        print(f"[TorDW] Ransomware.live groups: {len(groups)} groups updated")
        return len(groups)
    except Exception as e:
        print(f"[TorDW] Ransomware.live groups error: {e}")
        return 0

# ── SOURCE 2: Ransomwatch GitHub ──────────────────────────────────────────────
def fetch_ransomwatch():
    try:
        req = urllib.request.urlopen(RANSOMWATCH_POSTS, timeout=15)
        posts = json.loads(req.read())
        conn = get_db()
        c = conn.cursor()
        new = 0
        cutoff = (datetime.now(timezone.utc) - timedelta(days=7)).strftime("%Y-%m-%d")
        for post in posts:
            title = post.get("post_title","").strip()
            group = post.get("group_name","").strip()
            discovered = post.get("discovered","")
            if not title or not group: continue
            raw_hash = hashlib.md5(f"rw:{group}:{title}".encode()).hexdigest()
            try:
                c.execute("""INSERT OR IGNORE INTO dw_ransomware_victims
                    (group_name, victim_name, victim_sector, victim_country,
                     published_at, source, raw_hash, created_at)
                    VALUES (?,?,?,?,?,?,?,?)""", (
                    group, title[:100], guess_sector(title), guess_country(title),
                    str(discovered)[:10] if discovered else '', 'ransomwatch', raw_hash, _now()
                ))
                if c.rowcount > 0:
                    new += 1
                    if discovered and str(discovered)[:10] >= cutoff:
                        c.execute("""INSERT OR IGNORE INTO dw_live_feed
                            (feed_type, source, title, content, severity, keywords)
                            VALUES (?,?,?,?,?,?)""", (
                            'ransomware_victim', 'ransomwatch',
                            f"[{group.upper()}] {title}",
                            f"Ransomwatch: {group} listed {title}. Discovered: {discovered}",
                            'HIGH', json.dumps([group, 'ransomware'])
                        ))
            except: pass
        conn.commit()
        conn.close()
        print(f"[TorDW] Ransomwatch: +{new} new victims")
        _status["sources_active"].append("ransomwatch")
        return new
    except Exception as e:
        print(f"[TorDW] Ransomwatch error: {e}")
        return 0

# ── SOURCE 3: Ahmia Tor Search ────────────────────────────────────────────────
def search_ahmia(query, session):
    results = []
    try:
        url = f"http://juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion/search/?q={requests.utils.quote(query)}"
        r = session.get(url, timeout=30)
        if r.status_code != 200: return results
        soup = BeautifulSoup(r.content, 'lxml')
        for res in soup.find_all('li', class_='result')[:8]:
            title_el = res.find('h4')
            desc_el  = res.find('p')
            link_el  = res.find('a')
            title = title_el.get_text(strip=True) if title_el else ""
            desc  = desc_el.get_text(strip=True) if desc_el else ""
            href  = link_el['href'] if link_el and link_el.get('href') else ""
            if title:
                results.append({
                    "title": title[:150], "desc": desc[:300],
                    "url": href[:300], "query": query,
                    "source": "Ahmia", "severity": "HIGH"
                })
        if results:
            _status["sources_active"].append("Ahmia")
    except Exception as e:
        print(f"[TorDW] Ahmia '{query}' error: {e}")
    return results

def save_search_results(results, source="Ahmia"):
    if not results: return
    conn = get_db()
    c = conn.cursor()
    for r in results:
        phash = hashlib.md5(f"{source}:{r.get('title','')}".encode()).hexdigest()
        iocs = extract_iocs(r.get("desc",""))
        try:
            c.execute("""INSERT OR IGNORE INTO dw_live_feed
                (feed_type, source, title, content, severity, keywords, url, extra_data)
                VALUES (?,?,?,?,?,?,?,?)""", (
                'tor_search', source,
                r.get("title","")[:200],
                r.get("desc","")[:500],
                r.get("severity","HIGH"),
                json.dumps([r.get("query","")[:30]]),
                r.get("url","")[:300],
                json.dumps({"iocs": iocs, "query": r.get("query","")})
            ))
            c.execute("""INSERT OR IGNORE INTO dw_tor_hits
                (site_name, site_url, site_type, title, content_snippet,
                 iocs_extracted, severity, raw_hash)
                VALUES (?,?,?,?,?,?,?,?)""", (
                source, r.get("url","")[:200], "search",
                r.get("title","")[:200], r.get("desc","")[:300],
                json.dumps(iocs), r.get("severity","HIGH"), phash
            ))
        except: pass
    conn.commit()
    conn.close()

# ── SOURCE 4: CISA KEV ────────────────────────────────────────────────────────
def fetch_cisa_kev():
    try:
        s = clearnet_session()
        r = s.get("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", timeout=15)
        if r.status_code != 200: return 0
        vulns = r.json().get("vulnerabilities",[])
        conn = get_db()
        c = conn.cursor()
        new = 0
        # Get last 30 added
        for v in vulns[-30:]:
            cve = v.get("cveID","")
            vendor = v.get("vendorProject","")
            product = v.get("product","")
            desc = v.get("shortDescription","")
            date_added = v.get("dateAdded","")
            phash = hashlib.md5(f"kev:{cve}".encode()).hexdigest()
            try:
                c.execute("""INSERT OR IGNORE INTO dw_live_feed
                    (feed_type, source, title, content, severity, keywords, url, extra_data)
                    VALUES (?,?,?,?,?,?,?,?)""", (
                    'cisa_kev', 'CISA KEV',
                    f"[ACTIVELY EXPLOITED] {cve} — {vendor} {product}",
                    f"{desc} | Added to KEV: {date_added} | Requires immediate patching.",
                    'CRITICAL',
                    json.dumps([cve, vendor, product, 'actively exploited', 'patch required']),
                    f"https://nvd.nist.gov/vuln/detail/{cve}",
                    json.dumps({"cve_id":cve,"vendor":vendor,"product":product,"date_added":date_added})
                ))
                new += c.rowcount
                # Also save as vulnerability
                try:
                    c.execute("""INSERT OR IGNORE INTO vulnerabilities
                        (cve_id, description, severity, published_date, created_at)
                        VALUES (?,?,?,?,?)""", (
                        cve, desc[:300], 'CRITICAL', date_added, _now()
                    ))
                except: pass
            except: pass
        conn.commit()
        conn.close()
        print(f"[TorDW] CISA KEV: +{new} exploited CVEs")
        _status["sources_active"].append("CISA KEV")
        return new
    except Exception as e:
        print(f"[TorDW] CISA KEV error: {e}")
        return 0

# ── SOURCE 5: OTX AlienVault ──────────────────────────────────────────────────
def fetch_otx():
    try:
        import os
        key = os.getenv("OTX_API_KEY","")
        if not key: return 0
        s = clearnet_session()
        r = s.get("https://otx.alienvault.com/api/v1/pulses/subscribed",
            headers={"X-OTX-API-KEY": key}, timeout=15)
        if r.status_code != 200: return 0
        conn = get_db()
        c = conn.cursor()
        new = 0
        for pulse in r.json().get("results",[])[:10]:
            name = pulse.get("name","")
            desc = pulse.get("description","")
            tags = pulse.get("tags",[])
            # Save as live feed item
            phash = hashlib.md5(f"otx:{name}".encode()).hexdigest()
            try:
                c.execute("""INSERT OR IGNORE INTO dw_live_feed
                    (feed_type, source, title, content, severity, keywords, extra_data)
                    VALUES (?,?,?,?,?,?,?)""", (
                    'threat_intel', 'OTX AlienVault',
                    f"[OTX] {name[:120]}",
                    desc[:400],
                    'HIGH',
                    json.dumps(tags[:5]),
                    json.dumps({"pulse_id": pulse.get("id",""), "tags": tags[:5]})
                ))
                new += c.rowcount
            except: pass
            # Save IOCs
            for ind in pulse.get("indicators",[])[:20]:
                val = ind.get("indicator","")
                typ = ind.get("type","")
                if not val: continue
                try:
                    c.execute("""INSERT OR IGNORE INTO iocs
                        (value, type, source, confidence, malware_family, tags, created_at)
                        VALUES (?,?,?,?,?,?,?)""", (
                        val, typ, 'OTX-AlienVault', 80,
                        name[:50], json.dumps(tags[:3]), _now()
                    ))
                except: pass
        conn.commit()
        conn.close()
        _status["sources_active"].append("OTX")
        print(f"[TorDW] OTX: +{new} pulses")
        return new
    except Exception as e:
        print(f"[TorDW] OTX error: {e}")
        return 0

# ── SOURCE 6: Tor-based searches (XSS, Exploit.in, BreachForums signals) ──────
def fetch_tor_forum_intel(session):
    """Search Ahmia for forum intelligence."""
    queries = [
        ("ransomware victims 2026", "HIGH"),
        ("data breach database sale", "HIGH"),
        ("zero day exploit sale 2026", "CRITICAL"),
        ("corporate network access sale", "CRITICAL"),
        ("credentials dump 2026", "HIGH"),
        ("XSS exploit forum", "HIGH"),
        ("BreachForums leaked data", "HIGH"),
        ("Exploit.in access sale", "CRITICAL"),
        ("government data breach", "CRITICAL"),
        ("hospital ransomware attack", "CRITICAL"),
        ("financial institution breach", "CRITICAL"),
        ("initial access broker", "HIGH"),
    ]
    total = 0
    for query, severity in queries:
        results = search_ahmia(query, session)
        for r in results:
            r["severity"] = severity
        save_search_results(results, "Ahmia/DarkWeb")
        total += len(results)
        if results:
            print(f"[TorDW] Ahmia '{query}': {len(results)} results")
        time.sleep(random.uniform(3, 8))
    return total

# ── Tor connection check ───────────────────────────────────────────────────────
def update_tor_status(connected, tor_ip, total_victims):
    conn = get_db()
    c = conn.cursor()
    try:
        c.execute("""INSERT OR REPLACE INTO dw_tor_status
            (id, is_connected, tor_ip, last_check, total_victims, sites_checked, total_hits)
            VALUES (1,?,?,?,?,?,?)""", (
            1 if connected else 0, tor_ip or "", _now(),
            total_victims, _status["sites_checked"], _status["hits_found"]
        ))
        conn.commit()
    except: pass
    conn.close()

# ── Main scan ─────────────────────────────────────────────────────────────────
def run_tor_scan():
    _status["running"] = True
    _status["last_run"] = _now()
    _status["new_this_cycle"] = 0
    _status["sources_active"] = []
    _status["errors"] = []
    total = 0

    print("[TorDW] === Starting multi-source dark web scan ===")

    # 1. Ransomware.live (best real-time source)
    print("[TorDW] [1/6] Fetching ransomware.live victims...")
    total += fetch_ransomware_live()
    fetch_ransomware_live_groups()

    # 2. Ransomwatch historical
    print("[TorDW] [2/6] Fetching ransomwatch historical data...")
    total += fetch_ransomwatch()

    # 3. CISA KEV
    print("[TorDW] [3/6] Fetching CISA KEV...")
    total += fetch_cisa_kev()

    # 4. OTX
    print("[TorDW] [4/6] Fetching OTX AlienVault...")
    total += fetch_otx()

    # 5. Tor searches
    print("[TorDW] [5/6] Checking Tor connection...")
    connected, tor_ip = check_tor()
    if connected:
        print(f"[TorDW] Tor OK — IP: {tor_ip}")
        session = tor_session()
        print("[TorDW] [6/6] Searching dark web forums via Tor...")
        total += fetch_tor_forum_intel(session)
    else:
        print(f"[TorDW] Tor unavailable: {tor_ip}")

    # Get total victims count
    conn = get_db()
    c = conn.cursor()
    c.execute("SELECT COUNT(*) FROM dw_ransomware_victims")
    total_victims = c.fetchone()[0]
    conn.close()

    update_tor_status(connected, tor_ip if connected else "", total_victims)

    _status["running"] = False
    _status["hits_found"] += total
    _status["new_this_cycle"] = total
    _status["victims_found"] = total_victims
    print(f"[TorDW] === Done: {total} new hits, {total_victims} total victims, sources: {_status['sources_active']} ===")
    return total

# ── Scheduler ─────────────────────────────────────────────────────────────────
def _scheduler():
    print("[TorDW] Multi-source dark web scanner started — every 15 minutes")
    init_tor_schema()
    time.sleep(10)
    while True:
        try:
            run_tor_scan()
        except Exception as e:
            print(f"[TorDW] Scheduler error: {e}")
            _status["errors"].append(str(e)[:100])
        time.sleep(900)

def start_tor_scanner():
    init_tor_schema()
    t = threading.Thread(target=_scheduler, daemon=True, name="VHuntTorScanner")
    t.start()
    print("[TorDW] Dark web scanner started")

def get_status(): return _status

def get_live_feed(limit=100):
    conn = get_db()
    c = conn.cursor()
    try:
        c.execute("SELECT * FROM dw_live_feed ORDER BY created_at DESC LIMIT ?", (limit,))
        cols = [d[0] for d in c.description]
        rows = [dict(zip(cols,r)) for r in c.fetchall()]
    except: rows = []
    conn.close()
    return rows

def get_ransomware_victims(limit=500):
    conn = get_db()
    c = conn.cursor()
    try:
        c.execute("""SELECT * FROM dw_ransomware_victims
                     ORDER BY created_at DESC LIMIT ?""", (limit,))
        cols = [d[0] for d in c.description]
        rows = [dict(zip(cols,r)) for r in c.fetchall()]
    except: rows = []
    conn.close()
    return rows

def get_group_status(limit=100):
    conn = get_db()
    c = conn.cursor()
    try:
        c.execute("""SELECT * FROM dw_group_status
                     ORDER BY victim_count DESC, updated_at DESC LIMIT ?""", (limit,))
        cols = [d[0] for d in c.description]
        rows = [dict(zip(cols,r)) for r in c.fetchall()]
    except: rows = []
    conn.close()
    return rows

def get_tor_status():
    conn = get_db()
    c = conn.cursor()
    try:
        c.execute("SELECT * FROM dw_tor_status WHERE id=1")
        row = c.fetchone()
        result = dict(zip([d[0] for d in c.description], row)) if row else {"is_connected":0}
    except: result = {"is_connected":0}
    conn.close()
    return result
