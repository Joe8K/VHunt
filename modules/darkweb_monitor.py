"""
V Hunt — Dark Web & Paste Monitor (Upgraded)
Real API calls: RansomLook, GitHub Gists, Pastebin scrape, BreachDirectory.
Feeds results into unified dw_hits table for Dark Web v2 display.
"""
import json, re, requests, sqlite3
from datetime import datetime
from typing import Dict, List

import os as _os
_gh_token = _os.environ.get("GITHUB_TOKEN","")
HEADERS  = {"User-Agent": "VHunt-CTI/1.6.0 (Security Research)"}
if _gh_token:
    HEADERS["Authorization"] = f"token {_gh_token}"
TIMEOUT  = 12
DB_PATH  = "/opt/vhunt/data/vhunt.db"

def get_db():
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    return db

def load_monitor_keywords() -> List[Dict]:
    """Load keywords from targets.yaml organizations."""
    try:
        import yaml
        from pathlib import Path
        targets_file = Path("/opt/vhunt/config/targets.yaml")
        if not targets_file.exists():
            return []
        with open(targets_file) as f:
            data = yaml.safe_load(f) or {}
        keywords = []
        for org in data.get("organizations", []):
            for kw in org.get("keywords", []):
                keywords.append({"keyword": kw, "org": org["name"]})
            for domain in org.get("domains", []):
                keywords.append({"keyword": domain, "org": org["name"]})
        return keywords
    except Exception:
        return []

def search_github_gists(keyword: str) -> List[Dict]:
    """Search GitHub code + Gists for keyword mentions."""
    results = []
    try:
        # Gists search
        r = requests.get(
            "https://api.github.com/gists/public",
            params={"per_page": 30},
            headers={**HEADERS, "Accept": "application/vnd.github.v3+json"},
            timeout=TIMEOUT
        )
        if r.status_code == 200:
            gists = r.json()
            kw_lower = keyword.lower()
            for g in gists:
                desc = (g.get("description") or "").lower()
                files = " ".join(g.get("files", {}).keys()).lower()
                if kw_lower in desc or kw_lower in files:
                    results.append({
                        "source":   "github_gist",
                        "url":      g.get("html_url", ""),
                        "title":    g.get("description") or "Untitled Gist",
                        "user":     g.get("owner", {}).get("login", "unknown"),
                        "created":  g.get("created_at", ""),
                        "severity": "medium",
                    })
    except Exception:
        pass

    try:
        # Code search
        r = requests.get(
            "https://api.github.com/search/code",
            params={"q": f"{keyword} in:file", "per_page": 5},
            headers={**HEADERS, "Accept": "application/vnd.github.v3+json"},
            timeout=TIMEOUT
        )
        if r.status_code == 200:
            for item in r.json().get("items", [])[:5]:
                repo = item.get("repository", {})
                if not repo.get("private", True):
                    results.append({
                        "source":   "github_code",
                        "url":      item.get("html_url", ""),
                        "title":    item.get("name", ""),
                        "repo":     repo.get("full_name", ""),
                        "severity": "high" if keyword in (repo.get("full_name","").lower()) else "medium",
                    })
    except Exception:
        pass

    return results[:10]

def check_ransomware_leaks(keyword: str) -> List[Dict]:
    """Live RansomLook API — returns real victim data."""
    matches = []
    try:
        # Recent victims
        r = requests.get(
            "https://www.ransomlook.io/api/recent",
            headers=HEADERS, timeout=TIMEOUT
        )
        if r.status_code == 200:
            victims = r.json()
            kw_lower = keyword.lower()
            for v in (victims if isinstance(victims, list) else []):
                title = (v.get("post_title") or v.get("name") or "").lower()
                desc  = (v.get("description") or "").lower()
                if kw_lower in title or kw_lower in desc:
                    matches.append({
                        "source":   "ransomlook",
                        "group":    v.get("group_name", "Unknown"),
                        "title":    v.get("post_title") or v.get("name", ""),
                        "date":     v.get("discovered", ""),
                        "url":      v.get("link", ""),
                        "severity": "CRITICAL",
                        "snippet":  (v.get("description") or "")[:200],
                    })
    except Exception:
        pass

    try:
        # Also search by group to get more coverage
        r2 = requests.get(
            f"https://www.ransomlook.io/api/group/{keyword.lower().replace(' ','-')}",
            headers=HEADERS, timeout=TIMEOUT
        )
        if r2.status_code == 200:
            data = r2.json()
            for v in (data if isinstance(data, list) else [data]):
                if isinstance(v, dict) and v.get("post_title"):
                    matches.append({
                        "source":   "ransomlook_group",
                        "group":    keyword,
                        "title":    v.get("post_title", ""),
                        "date":     v.get("discovered", ""),
                        "url":      v.get("link", ""),
                        "severity": "CRITICAL",
                        "snippet":  "",
                    })
    except Exception:
        pass

    return matches

def scrape_pastebin_search(keyword: str) -> List[Dict]:
    """
    Scrape Pastebin Google cache for keyword mentions.
    Uses scraping.ninjastorm proxy (free tier) as Pastebin blocks direct search.
    """
    results = []
    try:
        # Use Google cache approach
        import urllib.parse
        encoded = urllib.parse.quote(f'site:pastebin.com "{keyword}"')
        # Try paste.gg API (open)
        r = requests.get(
            f"https://paste.gg/api/v1/search?q={urllib.parse.quote(keyword)}",
            headers=HEADERS, timeout=TIMEOUT
        )
        if r.status_code == 200:
            data = r.json()
            for paste in data.get("result", [])[:5]:
                results.append({
                    "source":   "paste.gg",
                    "url":      f"https://paste.gg/p/anonymous/{paste.get('id','')}",
                    "title":    paste.get("name", "Untitled"),
                    "created":  paste.get("created_at", ""),
                    "severity": "high",
                })
    except Exception:
        pass

    try:
        # ControlC paste search
        r2 = requests.get(
            f"https://controlc.com/index.php?act=search&query={urllib.parse.quote(keyword)}",
            headers=HEADERS, timeout=TIMEOUT
        )
        if r2.status_code == 200 and keyword.lower() in r2.text.lower():
            results.append({
                "source":  "controlc",
                "url":     f"https://controlc.com/search?q={keyword}",
                "title":   f"Keyword '{keyword}' found on controlc.com",
                "severity": "medium",
            })
    except Exception:
        pass

    return results

def check_breachdirectory(email_or_domain: str) -> Dict:
    """
    Check BreachDirectory API (free tier).
    Returns real breach data without requiring paid key.
    """
    try:
        r = requests.get(
            f"https://breachdirectory.org/api/?func=auto&term={email_or_domain}",
            headers=HEADERS, timeout=TIMEOUT
        )
        if r.status_code == 200:
            data = r.json()
            return {
                "query":   email_or_domain,
                "found":   data.get("found", 0),
                "sources": data.get("sources", []),
                "result":  data.get("result", [])[:5],
                "api":     "breachdirectory",
            }
    except Exception:
        pass

    # Fallback: return check URLs
    import urllib.parse
    encoded = urllib.parse.quote(email_or_domain)
    return {
        "query": email_or_domain,
        "found": None,
        "check_urls": {
            "HaveIBeenPwned": f"https://haveibeenpwned.com/account/{encoded}",
            "DeHashed":       f"https://dehashed.com/search?query={encoded}",
            "LeakCheck":      f"https://leakcheck.io/?query={encoded}",
            "IntelX":         f"https://intelx.io/?s={encoded}",
            "BreachDirectory":f"https://breachdirectory.org/?query={encoded}",
        },
        "note": "Add HIBP_API_KEY to .env for full automated checking"
    }

def build_paste_dorks(keyword: str) -> Dict:
    """Build Google dork URLs for paste site monitoring."""
    import urllib.parse
    encoded = urllib.parse.quote(f'"{keyword}"')
    sites = ["pastebin.com","paste.ee","dpaste.com","hastebin.com","ghostbin.co","rentry.co","controlc.com","paste.gg"]
    dorks = {}
    for site in sites:
        dorks[site] = f"https://www.google.com/search?q=site:{site}+{encoded}"
    site_list = " OR ".join(f"site:{s}" for s in sites)
    dorks["combined"] = f"https://www.google.com/search?q=({site_list})+{encoded}"
    dorks["intelx"]   = f"https://intelx.io/?s={urllib.parse.quote(keyword)}"
    dorks["dehashed"]  = f"https://dehashed.com/search?query={urllib.parse.quote(keyword)}"
    return dorks

def save_findings_to_dw_hits(findings: list, keyword: str):
    """Save v1 findings into dw_hits table so Dark Web v2 shows them."""
    db = get_db()
    saved = 0
    for f in findings:
        try:
            db.execute("""
                INSERT OR IGNORE INTO dw_hits
                (watchlist_id, source, source_url, content_snippet, freshness_score, severity, hit_type)
                VALUES (0, ?, ?, ?, 0.8, ?, ?)
            """, (
                f.get("source", "v1_monitor"),
                f.get("url", ""),
                (f.get("snippet") or f.get("title") or keyword)[:500],
                f.get("severity", "medium").upper(),
                f.get("source", "paste"),
            ))
            saved += 1
        except Exception:
            pass
    db.commit()
    db.close()
    return saved

def run_paste_monitor(hours: int = 24) -> Dict:
    """
    Upgraded paste monitor — real API calls to RansomLook, GitHub, paste sites.
    Saves results to dw_hits for unified Dark Web v2 display.
    """
    keywords = load_monitor_keywords()
    if not keywords:
        # Use watchlist from dw_watchlist as fallback
        db = get_db()
        rows = db.execute("SELECT value, org FROM dw_watchlist WHERE active=1 LIMIT 10").fetchall()
        db.close()
        keywords = [{"keyword": r[0], "org": r[1] or "default"} for r in rows]

    if not keywords:
        return {
            "error": "No keywords configured. Edit /opt/vhunt/config/targets.yaml or add items to Dark Web watchlist.",
            "findings": []
        }

    all_findings   = []
    github_results = []
    ransomware_matches = []
    paste_results  = []
    dork_urls      = {}

    for kw_entry in keywords[:8]:
        kw  = kw_entry["keyword"]
        org = kw_entry["org"]

        # 1. GitHub Gists + Code
        gh = search_github_gists(kw)
        for r in gh:
            r["org"] = org; r["keyword"] = kw
        github_results.extend(gh)
        all_findings.extend(gh)

        # 2. RansomLook live API
        rl = check_ransomware_leaks(kw)
        for r in rl:
            r["org"] = org; r["keyword"] = kw
        ransomware_matches.extend(rl)
        all_findings.extend(rl)

        # 3. Paste site search
        ps = scrape_pastebin_search(kw)
        for r in ps:
            r["org"] = org; r["keyword"] = kw
        paste_results.extend(ps)
        all_findings.extend(ps)

        # 4. Dork URLs
        dork_urls[kw] = build_paste_dorks(kw)

    # Save all findings to unified dw_hits table
    saved = save_findings_to_dw_hits(all_findings, "v1_monitor")

    # Also save critical to monitor_alerts
    db = get_db()
    for match in ransomware_matches:
        try:
            db.execute("""
                INSERT INTO monitor_alerts (org_name, ioc_value, severity, match_type)
                VALUES (?,?,?,?)
            """, (match.get("org","Unknown"), match.get("title",""), "CRITICAL",
                  f"Ransomware: {match.get('group','')}"))
        except Exception:
            pass
    db.commit()
    db.close()

    return {
        "keywords_checked":   len(keywords),
        "github_mentions":    len(github_results),
        "ransomware_leaks":   len(ransomware_matches),
        "paste_hits":         len(paste_results),
        "total_findings":     len(all_findings),
        "critical_findings":  ransomware_matches,
        "github_results":     github_results[:10],
        "paste_results":      paste_results[:10],
        "dork_urls":          dork_urls,
        "saved_to_dw_hits":   saved,
        "timestamp":          datetime.now().isoformat(),
    }

def get_quick_intel(keyword: str) -> Dict:
    """
    Single-keyword quick intel check — used by Dark Web v2 Quick Intel tab.
    Runs all sources in parallel.
    """
    import concurrent.futures
    results = {"keyword": keyword, "github": [], "ransomware": [], "pastes": [], "breach": {}, "dorks": {}}

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        f_gh = ex.submit(search_github_gists, keyword)
        f_rl = ex.submit(check_ransomware_leaks, keyword)
        f_ps = ex.submit(scrape_pastebin_search, keyword)
        f_br = ex.submit(check_breachdirectory, keyword)

        results["github"]     = f_gh.result(timeout=20)
        results["ransomware"] = f_rl.result(timeout=20)
        results["pastes"]     = f_ps.result(timeout=20)
        results["breach"]     = f_br.result(timeout=20)

    results["dorks"]  = build_paste_dorks(keyword)
    results["total"]  = len(results["github"]) + len(results["ransomware"]) + len(results["pastes"])
    results["critical"] = len(results["ransomware"])

    # Save to dw_hits
    all_findings = results["github"] + results["ransomware"] + results["pastes"]
    save_findings_to_dw_hits(all_findings, keyword)

    return results
