"""
V Hunt — DarkFail Threat Group Online Prober v1.0
Discovers current onion URLs for ransomware groups via:
- DarkFail.io (aggregates current onion URLs)
- ransomwatch GitHub (onion URL registry)
- Direct Tor probe of known URLs
- ahmia.fi search fallback
Updates dw_group_status table with real online/offline status
"""
import requests, sqlite3, json, time, threading, re, hashlib
from datetime import datetime, timezone, timedelta
from typing import Dict, List, Optional, Tuple

DB  = "/opt/vhunt/data/vhunt.db"
TOR = "socks5h://127.0.0.1:9050"

# Known DarkFail page sections to scrape
DARKFAIL_URL = "https://dark.fail"
DARKFAIL_TOR = "http://darkfailenbsdla5mal2mxn2uz66od5vtzd5qozslagrfzachha3f3id.onion"

# ransomwatch groups.json — authoritative onion list
RANSOMWATCH_GROUPS = "https://raw.githubusercontent.com/joshhighet/ransomwatch/main/groups.json"

# Timeout for Tor probe (onion sites are slow)
TOR_PROBE_TIMEOUT = 20
CLEARNET_TIMEOUT  = 10

_probe_status = {
    "running": False,
    "last_run": None,
    "groups_checked": 0,
    "groups_online": 0,
    "groups_offline": 0,
    "errors": [],
}

def get_db():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    return conn

def _now():
    return datetime.now(timezone.utc).isoformat()

def tor_session():
    s = requests.Session()
    s.proxies = {"http": TOR, "https": TOR}
    s.headers.update({
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; rv:124.0) Gecko/20100101 Firefox/124.0",
        "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.5",
        "Connection": "keep-alive",
    })
    return s

def clearnet_session():
    s = requests.Session()
    s.headers.update({
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; rv:115.0) Gecko/20100101 Firefox/115.0",
        "Accept": "text/html,application/json,*/*",
    })
    return s

# ── Schema ─────────────────────────────────────────────────────────────────────
def _ensure_schema():
    conn = get_db()
    c = conn.cursor()
    # Add missing columns to dw_group_status
    new_cols = [
        ("status",        "TEXT DEFAULT 'unknown'"),
        ("last_seen",     "TEXT DEFAULT ''"),
        ("onion_url",     "TEXT DEFAULT ''"),
        ("clearnet_url",  "TEXT DEFAULT ''"),
        ("description",   "TEXT DEFAULT ''"),
        ("countries",     "TEXT DEFAULT '[]'"),
        ("probe_error",   "TEXT DEFAULT ''"),
        ("darkfail_url",  "TEXT DEFAULT ''"),
    ]
    for col, ctype in new_cols:
        try:
            c.execute(f"ALTER TABLE dw_group_status ADD COLUMN {col} {ctype}")
            conn.commit()
        except Exception:
            pass  # already exists
    conn.close()

# ── Step 1: Fetch onion URLs from ransomwatch ──────────────────────────────────
def fetch_ransomwatch_onions() -> Dict[str, Dict]:
    """
    Fetch current onion URLs from ransomwatch groups.json.
    Returns: {group_name: {onion_urls: [...], meta: {...}}}
    """
    groups = {}
    try:
        s = clearnet_session()
        r = s.get(RANSOMWATCH_GROUPS, timeout=CLEARNET_TIMEOUT)
        if r.status_code != 200:
            print(f"[DarkFail] ransomwatch groups: HTTP {r.status_code}")
            return groups
        data = r.json()
        for group in data:
            name    = group.get("name", "").lower().strip()
            locations = group.get("locations", [])
            onions  = [loc.get("slug","") for loc in locations
                       if loc.get("slug","").endswith(".onion")]
            fqdns   = [loc.get("fqdn","") for loc in locations if loc.get("fqdn")]
            if name:
                groups[name] = {
                    "onion_urls":    onions,
                    "fqdns":         fqdns,
                    "parser":        group.get("parser",""),
                    "meta":          group.get("meta",{}),
                    "captcha":       group.get("captcha", False),
                    "victim_count":  0,
                }
        print(f"[DarkFail] ransomwatch: {len(groups)} groups with onion URLs")
    except Exception as e:
        print(f"[DarkFail] ransomwatch fetch error: {e}")
    return groups

# ── Step 2: Fetch DarkFail page ────────────────────────────────────────────────
def fetch_darkfail_urls() -> Dict[str, List[str]]:
    """
    Scrape dark.fail for current verified onion URLs.
    Returns: {service_name: [onion_url, ...]}
    """
    result = {}
    try:
        s = clearnet_session()
        r = s.get(DARKFAIL_URL, timeout=CLEARNET_TIMEOUT)
        if r.status_code != 200:
            print(f"[DarkFail] dark.fail HTTP {r.status_code}")
            return result
        text = r.text
        # Parse onion URLs from page
        onion_pattern = re.compile(r'([a-z2-7]{16,56}\.onion)', re.IGNORECASE)
        # Also look for service names near onion URLs
        # Simple approach: find all onion URLs and nearby text
        lines = text.split('\n')
        current_service = ""
        for line in lines:
            stripped = line.strip().lower()
            # Service name detection (usually in h2/h3 or bold)
            name_match = re.search(r'<h[23][^>]*>([^<]{3,40})</h[23]>', line, re.IGNORECASE)
            if name_match:
                current_service = name_match.group(1).strip().lower()
            # Onion URL detection
            onions = onion_pattern.findall(line)
            for onion in onions:
                if current_service:
                    result.setdefault(current_service, []).append(onion)
                else:
                    result.setdefault("unknown", []).append(onion)
        print(f"[DarkFail] dark.fail: {len(result)} services found")
    except Exception as e:
        print(f"[DarkFail] dark.fail fetch error: {e}")
    return result

# ── Step 3: Ahmia search for group onion ──────────────────────────────────────
def ahmia_search_group(group_name: str) -> List[str]:
    """Search ahmia.fi for onion URLs for a given group."""
    onions = []
    try:
        s = clearnet_session()
        query = f"{group_name} ransomware onion"
        r = s.get(f"https://ahmia.fi/search/?q={requests.utils.quote(query)}",
                  timeout=CLEARNET_TIMEOUT)
        if r.status_code != 200:
            return onions
        # Extract onion URLs from results
        onion_pattern = re.compile(r'([a-z2-7]{16,56}\.onion)', re.IGNORECASE)
        found = onion_pattern.findall(r.text)
        # Deduplicate
        seen = set()
        for o in found:
            if o not in seen:
                onions.append(o)
                seen.add(o)
        return onions[:5]
    except Exception:
        return onions

# ── Step 4: Probe onion URL via Tor ───────────────────────────────────────────
def probe_onion(onion_url: str) -> Tuple[bool, str, str]:
    """
    Probe an onion URL via Tor.
    Returns: (is_online, status_code_or_error, page_title)
    """
    if not onion_url:
        return False, "no_url", ""
    # Normalize URL
    url = onion_url if onion_url.startswith("http") else f"http://{onion_url}"
    try:
        s = tor_session()
        r = s.get(url, timeout=TOR_PROBE_TIMEOUT, allow_redirects=True)
        # Extract title
        title = ""
        title_match = re.search(r'<title[^>]*>([^<]{1,100})</title>', r.text, re.IGNORECASE)
        if title_match:
            title = title_match.group(1).strip()
        # Detect Cloudflare / captcha pages
        if r.status_code in (200, 301, 302, 403):
            return True, str(r.status_code), title
        else:
            return False, str(r.status_code), title
    except requests.exceptions.Timeout:
        return False, "timeout", ""
    except requests.exceptions.ConnectionError as e:
        err = str(e)
        if "Name or service not known" in err or "SOCKS5" in err:
            return False, "onion_unreachable", ""
        return False, f"conn_error:{err[:40]}", ""
    except Exception as e:
        return False, f"error:{str(e)[:40]}", ""

# ── Step 5: Get victim counts from DB ─────────────────────────────────────────
def _get_victim_counts() -> Dict[str, int]:
    conn = get_db()
    c = conn.cursor()
    counts = {}
    try:
        c.execute("""SELECT LOWER(group_name), COUNT(*) as cnt
                     FROM dw_ransomware_victims GROUP BY LOWER(group_name)""")
        for row in c.fetchall():
            counts[row[0]] = row[1]
    except Exception:
        pass
    conn.close()
    return counts

# ── Main prober ────────────────────────────────────────────────────────────────
def probe_all_groups(max_groups: int = 50, probe_tor: bool = True) -> Dict:
    """
    Main entry point. Probe all known ransomware groups for online status.
    Steps:
    1. Fetch onion URLs from ransomwatch
    2. Augment with DarkFail data
    3. Probe each via Tor (if probe_tor=True)
    4. Update dw_group_status table
    """
    _probe_status["running"] = True
    _probe_status["last_run"] = _now()
    _probe_status["errors"]   = []
    results = {"online": [], "offline": [], "unknown": [], "errors": []}

    _ensure_schema()

    # Fetch data sources
    print("[DarkFail] Fetching ransomwatch group registry...")
    rw_groups   = fetch_ransomwatch_onions()

    print("[DarkFail] Fetching DarkFail verified URLs...")
    df_urls     = fetch_darkfail_urls()

    victim_counts = _get_victim_counts()

    # Merge: prefer ransomwatch as primary, augment with darkfail
    all_groups = {}
    for name, data in rw_groups.items():
        all_groups[name] = data

    # Add darkfail entries not in ransomwatch
    for df_name, onions in df_urls.items():
        normalized = df_name.lower().replace(" ", "").replace("-", "")
        matched = False
        for rw_name in all_groups:
            rw_norm = rw_name.lower().replace(" ", "").replace("-", "")
            if normalized in rw_norm or rw_norm in normalized:
                # Augment existing entry
                all_groups[rw_name]["onion_urls"] = list(set(
                    all_groups[rw_name].get("onion_urls", []) + onions
                ))
                matched = True
                break
        if not matched and onions:
            all_groups[df_name] = {"onion_urls": onions, "fqdns": [], "victim_count": 0}

    print(f"[DarkFail] Total groups to check: {len(all_groups)}")

    conn = get_db()
    c    = conn.cursor()
    checked = 0

    for group_name, group_data in list(all_groups.items())[:max_groups]:
        onions       = group_data.get("onion_urls", [])
        victim_count = victim_counts.get(group_name.lower(), 0)
        is_online    = False
        online_url   = ""
        probe_err    = ""
        last_seen    = ""

        # Try probing up to 2 onion URLs
        if probe_tor and onions:
            for onion in onions[:2]:
                print(f"[DarkFail] Probing {group_name}: {onion[:30]}...")
                online, status, title = probe_onion(onion)
                if online:
                    is_online  = True
                    online_url = onion
                    last_seen  = _now()
                    print(f"[DarkFail] ✅ ONLINE: {group_name} ({status}) — {title[:40]}")
                    break
                else:
                    probe_err = status
                    print(f"[DarkFail] ❌ OFFLINE: {group_name} — {status}")
                time.sleep(1)  # Rate limit
        elif onions:
            # If not probing, mark as unknown with URL
            online_url = onions[0]

        status_str = "online" if is_online else ("offline" if onions else "unknown")

        # If offline and have victim count, try ahmia for new URL
        if not is_online and victim_count > 0 and not onions:
            print(f"[DarkFail] Searching Ahmia for {group_name}...")
            found_onions = ahmia_search_group(group_name)
            if found_onions:
                online_url = found_onions[0]
                if probe_tor:
                    online, status, _ = probe_onion(found_onions[0])
                    if online:
                        is_online  = True
                        last_seen  = _now()
                        status_str = "online"
                        print(f"[DarkFail] ✅ Found via Ahmia: {group_name}")

        # Upsert into DB — UPDATE first, INSERT if not exists
        try:
            existing = c.execute(
                "SELECT id, last_seen FROM dw_group_status WHERE group_name=?",
                (group_name,)
            ).fetchone()

            keep_last_seen = last_seen if is_online else (existing[1] if existing else "")

            if existing:
                c.execute("""UPDATE dw_group_status SET
                    onion_url    = ?,
                    is_online    = ?,
                    victim_count = ?,
                    status       = ?,
                    last_seen    = ?,
                    probe_error  = ?,
                    updated_at   = ?
                    WHERE group_name = ?""",
                    (online_url, 1 if is_online else 0, victim_count,
                     status_str, keep_last_seen, probe_err, _now(), group_name))
            else:
                c.execute("""INSERT INTO dw_group_status
                    (group_name, onion_url, is_online, victim_count, last_post,
                     status, last_seen, probe_error, updated_at)
                    VALUES (?,?,?,?,?,?,?,?,?)""",
                    (group_name, online_url, 1 if is_online else 0,
                     victim_count, last_seen, status_str,
                     keep_last_seen, probe_err, _now()))
            conn.commit()
        except Exception as e:
            print(f"[DarkFail] DB error for {group_name}: {e}")
            results["errors"].append(f"{group_name}: {e}")

        if is_online:
            results["online"].append(group_name)
        elif onions:
            results["offline"].append(group_name)
        else:
            results["unknown"].append(group_name)

        checked += 1

    conn.close()

    _probe_status["running"]        = False
    _probe_status["groups_checked"] = checked
    _probe_status["groups_online"]  = len(results["online"])
    _probe_status["groups_offline"] = len(results["offline"])

    print(f"[DarkFail] Done — online:{len(results['online'])}, offline:{len(results['offline'])}, unknown:{len(results['unknown'])}")
    return {
        "checked":  checked,
        "online":   len(results["online"]),
        "offline":  len(results["offline"]),
        "unknown":  len(results["unknown"]),
        "online_groups":  results["online"][:20],
        "offline_groups": results["offline"][:20],
        "errors":   results["errors"][:10],
        "timestamp": _now(),
    }

def get_group_status_summary() -> List[Dict]:
    """Get current group status from DB for display."""
    conn = get_db()
    c    = conn.cursor()
    try:
        c.execute("""SELECT group_name, onion_url, is_online, victim_count,
                            status, last_seen, probe_error, updated_at
                     FROM dw_group_status
                     ORDER BY is_online DESC, victim_count DESC, group_name ASC
                     LIMIT 334""")
        rows = []
        for r in c.fetchall():
            rows.append({
                "name":         r[0],
                "onion_url":    r[1] or "",
                "is_online":    bool(r[2]),
                "victim_count": r[3] or 0,
                "status":       r[4] or "unknown",
                "last_seen":    r[5] or "",
                "probe_error":  r[6] or "",
                "updated_at":   r[7] or "",
            })
        conn.close()
        return rows
    except Exception as e:
        conn.close()
        return [{"error": str(e)}]

def get_probe_status() -> Dict:
    return _probe_status

def _scheduler():
    """Run group prober every 6 hours."""
    INTERVAL = 6 * 3600
    print("[DarkFail] Threat group prober started — every 6 hours")
    _ensure_schema()
    time.sleep(60)  # Wait for startup
    probe_all_groups(max_groups=100, probe_tor=True)
    while True:
        time.sleep(INTERVAL)
        probe_all_groups(max_groups=100, probe_tor=True)

def start_prober_scheduler():
    _ensure_schema()
    t = threading.Thread(target=_scheduler, daemon=True, name="VHuntDarkFailProber")
    t.start()
    print("[DarkFail] Threat group prober scheduler started")
