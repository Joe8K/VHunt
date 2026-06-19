"""
socint_advanced.py — V Hunt SOCINT Platform
File 3 of 5: Advanced OSINT Pivoting, Network Analysis, Avatar Biometrics,
             Export Engine, Background Scheduler, Integration Hooks

Covers:
  - Avatar/VR biometric pattern analysis
  - Deep OSINT pivot chains (username → email → domain → IP → org)
  - Cross-platform handle correlation
  - Dark web persona linkage
  - Network centrality analysis (identify key nodes in social graphs)
  - Influence propagation modeling
  - Automated threat actor profiling
  - Full export engine (STIX 2.1, CSV, PDF-ready JSON, MISP)
  - Background scheduler (runs collectors on schedule)
  - Integration hooks into V Hunt existing modules
"""

import os
import re
import csv
import json
import time
import uuid
import hashlib
import logging
import sqlite3
import requests
import threading
import schedule
from datetime import datetime, timezone, timedelta
from typing import Optional
from io import StringIO
from urllib.parse import quote_plus

logger = logging.getLogger("socint_advanced")

DB_PATH = os.environ.get("VHUNT_DB", "/opt/vhunt/data/vhunt.db")

def get_db():
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=30000")
    conn.row_factory = sqlite3.Row
    return conn

# ─────────────────────────────────────────────
# AI BRIDGE (same pattern as socint_ai.py)
# ─────────────────────────────────────────────
def _ai_query(prompt: str, system: str = "", max_tokens: int = 1500) -> str:
    try:
        import sys
        sys.path.insert(0, "/opt/vhunt/modules")
        from ai_provider import AIProvider
        provider = AIProvider()
        messages = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})
        result = provider.complete(messages=messages, max_tokens=max_tokens)
        if isinstance(result, dict):
            return result.get("content", result.get("text", str(result)))
        return str(result)
    except Exception as e:
        logger.error(f"AI error: {e}")
        api_key = os.environ.get("GROQ_API_KEY", "")
        if not api_key:
            return json.dumps({"error": "no AI provider"})
        try:
            headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}
            msgs = []
            if system:
                msgs.append({"role": "system", "content": system})
            msgs.append({"role": "user", "content": prompt})
            resp = requests.post(
                "https://api.groq.com/openai/v1/chat/completions",
                headers=headers,
                json={"model": "llama3-70b-8192", "messages": msgs,
                      "max_tokens": max_tokens, "temperature": 0.2},
                timeout=30
            )
            return resp.json()["choices"][0]["message"]["content"]
        except Exception as e2:
            return json.dumps({"error": str(e2)})

def _safe_json(text: str) -> dict:
    text = text.strip()
    text = re.sub(r'^```(?:json)?\s*', '', text)
    text = re.sub(r'\s*```$', '', text)
    try:
        return json.loads(text)
    except Exception:
        return {"raw": text, "parse_error": True}

# ─────────────────────────────────────────────
# ADDITIONAL SCHEMA
# ─────────────────────────────────────────────
ADV_SCHEMA = """
CREATE TABLE IF NOT EXISTS socint_pivot_chains (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    seed_value TEXT NOT NULL,
    seed_type TEXT NOT NULL,
    pivot_chain TEXT,
    discovered_assets TEXT,
    threat_actor_match TEXT,
    confidence REAL DEFAULT 0.0,
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS socint_handle_correlations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    handle TEXT NOT NULL,
    platform TEXT NOT NULL,
    correlated_handles TEXT,
    correlation_method TEXT,
    confidence REAL DEFAULT 0.0,
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS socint_threat_actors (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_id TEXT UNIQUE,
    name TEXT,
    aliases TEXT,
    platforms TEXT,
    handles TEXT,
    ttps TEXT,
    targets TEXT,
    motivation TEXT,
    sophistication TEXT,
    first_seen TEXT,
    last_seen TEXT,
    iocs TEXT,
    confidence REAL DEFAULT 0.0,
    ai_profile TEXT,
    created_at TEXT DEFAULT (datetime('now')),
    updated_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS socint_exports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    export_type TEXT,
    filename TEXT,
    record_count INTEGER DEFAULT 0,
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS socint_scheduler_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_name TEXT,
    status TEXT,
    records_collected INTEGER DEFAULT 0,
    duration_seconds REAL DEFAULT 0,
    errors TEXT,
    run_at TEXT DEFAULT (datetime('now'))
);
"""

def init_advanced_db():
    conn = get_db()
    try:
        for stmt in ADV_SCHEMA.strip().split(";"):
            s = stmt.strip()
            if s:
                conn.execute(s)
        conn.commit()
    finally:
        conn.close()

# ═══════════════════════════════════════════════════════════
# AVATAR / VR BIOMETRIC ANALYSIS
# ═══════════════════════════════════════════════════════════

AVATAR_MOVEMENT_SIGNALS = [
    "hand tremor", "movement pattern", "gait", "typing rhythm",
    "mouse movement", "reaction time", "head tracking",
    "controller input", "avatar position", "locomotion style",
]

def analyze_avatar_biometrics(content: str, platform: str = "metaverse",
                               behavioral_data: dict = None) -> dict:
    """
    Analyze VR/Metaverse/gaming behavioral signals to identify users
    by their unique movement, interaction, and spatial patterns.

    Works from:
    - Text descriptions of VR behavior
    - Gaming session logs
    - Avatar interaction patterns mentioned in posts
    - Controller/input timing patterns
    """
    behavioral_data = behavioral_data or {}

    system = (
        "You are a behavioral biometrics analyst specializing in VR/Metaverse identity. "
        "Unique movement patterns, interaction habits, and spatial behaviors "
        "create a biometric fingerprint that persists across platforms and avatars. "
        "JSON only."
    )
    prompt = f"""Analyze VR/avatar/gaming behavioral signals to build a biometric fingerprint.

PLATFORM: {platform}
CONTENT/DESCRIPTION: {content[:1500]}
BEHAVIORAL DATA: {json.dumps(behavioral_data)}

Identify unique behavioral markers:
- Locomotion style (teleport preference, smooth movement, speed)
- Interaction patterns (how they grab objects, hand dominance)
- Social proxemics (how close they stand to others)
- Typing/input cadence and rhythm
- Reaction time patterns
- Spatial navigation habits
- Avatar customization choices
- Voice/communication patterns if described

Respond with JSON:
{{
  "biometric_markers": [
    {{"marker_type": "...", "description": "...", "uniqueness_score": 0.0-1.0}}
  ],
  "handedness": "left/right/ambidextrous/unknown",
  "skill_level": "novice/intermediate/advanced/expert",
  "estimated_age_range": "estimate based on patterns",
  "physical_characteristics": ["any physical trait indicators from movement"],
  "platform_history": ["platforms this pattern is consistent with"],
  "identity_confidence": 0.0-1.0,
  "cross_platform_signature": "unique behavioral signature string for matching",
  "recommended_correlation": ["other databases/platforms to check for matching pattern"]
}}"""

    raw = _ai_query(prompt, system)
    result = _safe_json(raw)
    result["platform"] = platform
    result["analysis_type"] = "avatar_biometrics"
    return result

# ═══════════════════════════════════════════════════════════
# DEEP OSINT PIVOT ENGINE
# ═══════════════════════════════════════════════════════════

def pivot_from_handle(handle: str, platform: str, depth: int = 3) -> dict:
    """
    Full OSINT pivot chain starting from a social media handle.
    Chains: handle → email → domain → IP → org → related handles

    Uses only free/unauthenticated sources.
    Depth controls how many pivot steps to take.
    """
    chain = {
        "seed": {"type": "handle", "value": handle, "platform": platform},
        "pivots": [],
        "discovered": {
            "handles": set(),
            "emails": set(),
            "domains": set(),
            "ips": set(),
            "orgs": set(),
            "usernames": set(),
        },
        "errors": []
    }

    headers = {"User-Agent": "Mozilla/5.0 (compatible; VHuntSOCINT/1.0)"}

    # Step 1 — Platform profile scrape
    profile_data = {}

    if platform == "github":
        try:
            resp = requests.get(
                f"https://api.github.com/users/{handle}",
                headers=headers, timeout=10
            )
            if resp.status_code == 200:
                data = resp.json()
                profile_data = {
                    "email": data.get("email", ""),
                    "blog": data.get("blog", ""),
                    "company": data.get("company", ""),
                    "location": data.get("location", ""),
                    "name": data.get("name", ""),
                    "bio": data.get("bio", ""),
                    "twitter": data.get("twitter_username", ""),
                }
                if profile_data.get("email"):
                    chain["discovered"]["emails"].add(profile_data["email"])
                if profile_data.get("blog"):
                    domain = re.sub(r'https?://', '', profile_data["blog"]).split("/")[0]
                    if domain:
                        chain["discovered"]["domains"].add(domain)
                if profile_data.get("twitter"):
                    chain["discovered"]["handles"].add(f"twitter:{profile_data['twitter']}")
                chain["pivots"].append({
                    "step": 1, "source": "github_profile",
                    "data": profile_data, "confidence": 0.95
                })

            # Get repos for additional signals
            repos_resp = requests.get(
                f"https://api.github.com/users/{handle}/repos?per_page=10&sort=updated",
                headers=headers, timeout=10
            )
            if repos_resp.status_code == 200:
                repos = repos_resp.json()
                for repo in repos:
                    # Check repo for contact info in README
                    homepage = repo.get("homepage", "")
                    if homepage:
                        domain = re.sub(r'https?://', '', homepage).split("/")[0]
                        if domain and "." in domain:
                            chain["discovered"]["domains"].add(domain)

        except Exception as e:
            chain["errors"].append(f"github_pivot: {str(e)[:80]}")

    elif platform == "reddit":
        try:
            resp = requests.get(
                f"https://www.reddit.com/user/{handle}/about.json",
                headers={**headers, "Accept": "application/json"}, timeout=10
            )
            if resp.status_code == 200:
                data = resp.json().get("data", {})
                profile_data = {
                    "name": data.get("name", ""),
                    "created": data.get("created_utc", 0),
                    "comment_karma": data.get("comment_karma", 0),
                    "link_karma": data.get("link_karma", 0),
                    "has_verified_email": data.get("has_verified_email", False),
                    "subreddits_active": []
                }
                chain["pivots"].append({
                    "step": 1, "source": "reddit_profile",
                    "data": profile_data, "confidence": 0.9
                })
        except Exception as e:
            chain["errors"].append(f"reddit_pivot: {str(e)[:80]}")

    elif platform == "mastodon":
        try:
            # Extract instance if handle contains @instance
            parts = handle.split("@")
            user = parts[0].lstrip("@")
            instance = parts[-1] if len(parts) > 1 else "mastodon.social"
            resp = requests.get(
                f"https://{instance}/api/v1/accounts/lookup?acct={user}",
                headers=headers, timeout=10
            )
            if resp.status_code == 200:
                data = resp.json()
                bio = re.sub(r'<[^>]+>', ' ', data.get("note", ""))
                # Extract emails and domains from bio
                emails = re.findall(r'\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b', bio)
                domains = re.findall(r'https?://([^\s/]+)', bio)
                for e in emails:
                    chain["discovered"]["emails"].add(e)
                for d in domains:
                    chain["discovered"]["domains"].add(d)
                profile_data = {
                    "display_name": data.get("display_name", ""),
                    "bio": bio[:500],
                    "fields": data.get("fields", []),
                    "followers": data.get("followers_count", 0),
                    "url": data.get("url", ""),
                }
                chain["pivots"].append({
                    "step": 1, "source": "mastodon_profile",
                    "data": profile_data, "confidence": 0.9
                })
        except Exception as e:
            chain["errors"].append(f"mastodon_pivot: {str(e)[:80]}")

    # Step 2 — Username search across platforms (if depth >= 2)
    if depth >= 2:
        username_platforms = [
            ("github",      f"https://github.com/{handle}"),
            ("gitlab",      f"https://gitlab.com/{handle}"),
            ("twitter",     f"https://twitter.com/{handle}"),
            ("instagram",   f"https://www.instagram.com/{handle}/"),
            ("tiktok",      f"https://www.tiktok.com/@{handle}"),
            ("youtube",     f"https://www.youtube.com/@{handle}"),
            ("medium",      f"https://medium.com/@{handle}"),
            ("reddit",      f"https://www.reddit.com/user/{handle}"),
            ("pastebin",    f"https://pastebin.com/u/{handle}"),
            ("keybase",     f"https://keybase.io/{handle}"),
            ("hackerone",   f"https://hackerone.com/{handle}"),
            ("bugcrowd",    f"https://bugcrowd.com/{handle}"),
            ("dockerhub",   f"https://hub.docker.com/u/{handle}"),
            ("pypi",        f"https://pypi.org/user/{handle}/"),
            ("npmjs",       f"https://www.npmjs.com/~{handle}"),
        ]

        found_on = []
        for plat, url in username_platforms:
            if plat == platform:
                continue
            try:
                resp = requests.get(
                    url, headers=headers, timeout=6,
                    allow_redirects=True
                )
                if resp.status_code == 200 and handle.lower() in resp.url.lower():
                    found_on.append({"platform": plat, "url": url, "status": 200})
                    chain["discovered"]["handles"].add(f"{plat}:{handle}")
            except Exception:
                pass

        if found_on:
            chain["pivots"].append({
                "step": 2, "source": "cross_platform_username",
                "data": {"found_on": found_on}, "confidence": 0.8
            })

    # Step 3 — Domain/email pivots (if depth >= 3)
    if depth >= 3 and chain["discovered"]["domains"]:
        for domain in list(chain["discovered"]["domains"])[:3]:
            # WHOIS via RDAP (free, no key)
            try:
                rdap_url = f"https://rdap.org/domain/{domain}"
                resp = requests.get(rdap_url, headers=headers, timeout=10)
                if resp.status_code == 200:
                    data = resp.json()
                    entities = data.get("entities", [])
                    for entity in entities:
                        vcards = entity.get("vcardArray", [None, []])[1]
                        for vcard in vcards:
                            if isinstance(vcard, list) and len(vcard) >= 4:
                                if vcard[0] == "email":
                                    chain["discovered"]["emails"].add(str(vcard[3]))
                                elif vcard[0] == "org":
                                    chain["discovered"]["orgs"].add(str(vcard[3]))

                    chain["pivots"].append({
                        "step": 3, "source": f"rdap_whois:{domain}",
                        "data": {
                            "domain": domain,
                            "registered": data.get("events", [{}])[0].get("eventDate", ""),
                            "registrar": data.get("entities", [{}])[0].get("handle", ""),
                        },
                        "confidence": 0.85
                    })
            except Exception as e:
                chain["errors"].append(f"rdap:{domain}: {str(e)[:60]}")

            # crt.sh certificate transparency (free)
            try:
                crt_url = f"https://crt.sh/?q=%25.{domain}&output=json"
                resp = requests.get(crt_url, headers=headers, timeout=12)
                if resp.status_code == 200:
                    certs = resp.json()
                    subdomains = set()
                    emails_from_certs = set()
                    for cert in certs[:20]:
                        name = cert.get("name_value", "")
                        for sub in name.split("\n"):
                            if domain in sub:
                                subdomains.add(sub.strip())
                        issuer = cert.get("issuer_name", "")
                        email_hits = re.findall(
                            r'\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b',
                            issuer
                        )
                        emails_from_certs.update(email_hits)

                    for email in emails_from_certs:
                        chain["discovered"]["emails"].add(email)

                    chain["pivots"].append({
                        "step": 3, "source": f"crt_sh:{domain}",
                        "data": {
                            "subdomains": list(subdomains)[:10],
                            "cert_count": len(certs)
                        },
                        "confidence": 0.9
                    })
            except Exception as e:
                chain["errors"].append(f"crt_sh:{domain}: {str(e)[:60]}")

    # Convert sets to lists for JSON
    chain["discovered"] = {k: list(v) for k, v in chain["discovered"].items()}

    # AI threat actor matching
    if any(chain["discovered"].values()):
        system = (
            "You are a threat intelligence analyst. "
            "Based on OSINT pivot results, identify potential threat actor matches "
            "and assess the overall threat profile. JSON only."
        )
        prompt = f"""Analyze these OSINT pivot results and assess the threat profile.

HANDLE: {handle} on {platform}
PIVOT CHAIN STEPS: {len(chain['pivots'])}
DISCOVERED ASSETS:
{json.dumps(chain['discovered'], indent=2)}
PROFILE DATA:
{json.dumps(profile_data, indent=2)}

Respond with JSON:
{{
  "threat_actor_match": "any known threat actor this resembles",
  "actor_type": "nation_state/cybercriminal/hacktivist/researcher/civilian/unknown",
  "technical_sophistication": "low/medium/high/advanced",
  "operational_security": "poor/moderate/good/excellent",
  "key_findings": ["most significant discoveries from the pivot chain"],
  "risk_assessment": "none/low/medium/high/critical",
  "recommended_next_pivots": ["next OSINT steps"],
  "confidence": 0.0-1.0
}}"""

        ai_result = _safe_json(_ai_query(prompt, system))
        chain["ai_assessment"] = ai_result

    # Save to DB
    conn = get_db()
    try:
        conn.execute("""
            INSERT INTO socint_pivot_chains
            (seed_value, seed_type, pivot_chain, discovered_assets,
             threat_actor_match, confidence)
            VALUES (?,?,?,?,?,?)
        """, (
            handle, f"handle:{platform}",
            json.dumps(chain["pivots"]),
            json.dumps(chain["discovered"]),
            chain.get("ai_assessment", {}).get("threat_actor_match", ""),
            chain.get("ai_assessment", {}).get("confidence", 0.0)
        ))
        conn.commit()
    except Exception as e:
        logger.error(f"pivot save: {e}")
    finally:
        conn.close()

    return chain

def pivot_from_email(email: str) -> dict:
    """
    Pivot from email address to profiles, domains, breaches.
    Uses: HaveIBeenPwned (needs key), Hunter.io (needs key),
    and free methods: email header analysis, domain WHOIS.
    """
    chain = {"seed": {"type": "email", "value": email}, "pivots": [], "discovered": {}}
    headers = {"User-Agent": "VHuntSOCINT/1.0"}

    domain = email.split("@")[-1]

    # RDAP on domain
    try:
        resp = requests.get(f"https://rdap.org/domain/{domain}", headers=headers, timeout=10)
        if resp.status_code == 200:
            data = resp.json()
            chain["pivots"].append({
                "source": "rdap_email_domain",
                "domain": domain,
                "data": {
                    "registrar": data.get("entities", [{}])[0].get("handle", ""),
                    "registered": data.get("events", [{}])[0].get("eventDate", ""),
                }
            })
    except Exception as e:
        chain["discovered"]["rdap_error"] = str(e)[:60]

    # Hunter.io (if key configured)
    hunter_key = os.environ.get("HUNTER_API_KEY", "")
    if hunter_key:
        try:
            resp = requests.get(
                f"https://api.hunter.io/v2/email-verifier?email={email}&api_key={hunter_key}",
                headers=headers, timeout=10
            )
            if resp.status_code == 200:
                data = resp.json().get("data", {})
                chain["pivots"].append({
                    "source": "hunter_io",
                    "data": {
                        "status": data.get("status", ""),
                        "score": data.get("score", 0),
                        "first_name": data.get("first_name", ""),
                        "last_name": data.get("last_name", ""),
                        "position": data.get("position", ""),
                        "twitter": data.get("twitter", ""),
                        "linkedin": data.get("linkedin_url", ""),
                        "phone_number": data.get("phone_number", ""),
                    }
                })
        except Exception as e:
            chain["discovered"]["hunter_error"] = str(e)[:60]

    # HIBP breach check (if key configured)
    hibp_key = os.environ.get("HIBP_API_KEY", "")
    if hibp_key:
        try:
            resp = requests.get(
                f"https://haveibeenpwned.com/api/v3/breachedaccount/{quote_plus(email)}",
                headers={**headers, "hibp-api-key": hibp_key}, timeout=10
            )
            if resp.status_code == 200:
                breaches = resp.json()
                chain["pivots"].append({
                    "source": "hibp",
                    "breach_count": len(breaches),
                    "breaches": [b.get("Name", "") for b in breaches[:10]]
                })
        except Exception as e:
            chain["discovered"]["hibp_error"] = str(e)[:60]

    chain["discovered"]["domain"] = domain
    return chain

# ═══════════════════════════════════════════════════════════
# CROSS-PLATFORM HANDLE CORRELATION
# ═══════════════════════════════════════════════════════════

def correlate_handles(conn, handle: str, platform: str) -> dict:
    """
    Find all likely same-person accounts across platforms
    using username similarity, behavioral matching, and shared artifacts.
    """
    result = {
        "source_handle": handle,
        "source_platform": platform,
        "correlated": [],
        "confidence_summary": {}
    }

    # 1. Exact username match on other platforms
    exact_matches = []
    check_platforms = [
        ("github",   f"https://api.github.com/users/{handle}"),
        ("reddit",   f"https://www.reddit.com/user/{handle}/about.json"),
        ("gitlab",   f"https://gitlab.com/api/v4/users?username={handle}"),
        ("keybase",  f"https://keybase.io/_/api/1.0/user/lookup.json?usernames={handle}"),
    ]

    headers = {"User-Agent": "VHuntSOCINT/1.0"}
    for plat, url in check_platforms:
        if plat == platform:
            continue
        try:
            resp = requests.get(url, headers=headers, timeout=8)
            if resp.status_code == 200:
                data = resp.json()
                if data and (isinstance(data, dict) and data.get("login") or
                             isinstance(data, list) and data):
                    exact_matches.append({
                        "platform": plat,
                        "handle": handle,
                        "url": url,
                        "match_type": "exact_username",
                        "confidence": 0.75
                    })
        except Exception:
            pass

    result["correlated"].extend(exact_matches)

    # 2. Behavioral similarity matching from existing social_posts
    # Get posts from source handle
    source_posts = conn.execute("""
        SELECT content FROM social_posts
        WHERE author=? AND platform=?
        ORDER BY timestamp DESC LIMIT 50
    """, (handle, platform)).fetchall()

    if source_posts:
        source_text = " ".join([r["content"] for r in source_posts])
        source_words = set(re.findall(r'\b[a-zA-Z]{5,}\b', source_text.lower()))

        # Find other handles with similar vocabulary
        other_handles = conn.execute("""
            SELECT DISTINCT author, platform, COUNT(*) as post_count
            FROM social_posts
            WHERE author != ? OR platform != ?
            GROUP BY author, platform
            HAVING post_count >= 5
            LIMIT 100
        """, (handle, platform)).fetchall()

        for other in other_handles:
            other_posts = conn.execute("""
                SELECT content FROM social_posts
                WHERE author=? AND platform=?
                LIMIT 30
            """, (other["author"], other["platform"])).fetchall()

            if not other_posts:
                continue

            other_text = " ".join([r["content"] for r in other_posts])
            other_words = set(re.findall(r'\b[a-zA-Z]{5,}\b', other_text.lower()))

            # Jaccard similarity
            intersection = len(source_words & other_words)
            union = len(source_words | other_words)
            similarity = intersection / union if union > 0 else 0

            if similarity >= 0.35:
                result["correlated"].append({
                    "platform": other["platform"],
                    "handle": other["author"],
                    "match_type": "vocabulary_similarity",
                    "similarity_score": round(similarity, 3),
                    "confidence": round(similarity * 0.8, 3)
                })

    # 3. Shared IOC correlation
    # Find other handles that posted the same IOCs
    source_iocs = conn.execute("""
        SELECT DISTINCT si.ioc_value
        FROM social_iocs si
        JOIN social_posts sp ON si.post_id = sp.id
        WHERE sp.author=? AND sp.platform=?
        AND si.confidence >= 0.8
    """, (handle, platform)).fetchall()

    if source_iocs:
        ioc_values = [r["ioc_value"] for r in source_iocs]
        for ioc_val in ioc_values[:10]:
            matching = conn.execute("""
                SELECT DISTINCT sp.author, sp.platform
                FROM social_iocs si
                JOIN social_posts sp ON si.post_id = sp.id
                WHERE si.ioc_value=?
                AND (sp.author != ? OR sp.platform != ?)
            """, (ioc_val, handle, platform)).fetchall()

            for match in matching:
                result["correlated"].append({
                    "platform": match["platform"],
                    "handle": match["author"],
                    "match_type": "shared_ioc",
                    "shared_ioc": ioc_val,
                    "confidence": 0.7
                })

    # Deduplicate correlations
    seen = set()
    deduped = []
    for c in result["correlated"]:
        key = f"{c['platform']}:{c['handle']}"
        if key not in seen:
            seen.add(key)
            deduped.append(c)

    result["correlated"] = sorted(deduped, key=lambda x: x.get("confidence", 0), reverse=True)
    result["total_correlations"] = len(result["correlated"])

    # Save to DB
    try:
        conn.execute("""
            INSERT INTO socint_handle_correlations
            (handle, platform, correlated_handles, correlation_method, confidence)
            VALUES (?,?,?,?,?)
        """, (
            handle, platform,
            json.dumps(result["correlated"]),
            "username+vocabulary+ioc",
            max((c.get("confidence", 0) for c in result["correlated"]), default=0.0)
        ))
        conn.commit()
    except Exception as e:
        logger.error(f"handle correlation save: {e}")

    return result

# ═══════════════════════════════════════════════════════════
# NETWORK CENTRALITY ANALYSIS
# ═══════════════════════════════════════════════════════════

def analyze_network_centrality(conn, platform: str = None, days: int = 7) -> dict:
    """
    Compute network centrality metrics to identify the most important nodes
    (influencers, bridges, key spreaders) in the SOCINT network graph.
    """
    since = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()

    # Build adjacency from social_network_map
    query = """
        SELECT source_handle, target_handle, weight
        FROM social_network_map
        WHERE first_seen >= ?
    """
    params = [since]
    if platform:
        query += " AND platform=?"
        params.append(platform)

    edges = conn.execute(query, params).fetchall()

    if not edges:
        return {"status": "no_network_data", "days": days}

    # Build adjacency list
    adjacency = {}
    all_nodes = set()
    for edge in edges:
        src = edge["source_handle"]
        tgt = edge["target_handle"]
        w = edge["weight"]
        all_nodes.add(src)
        all_nodes.add(tgt)
        if src not in adjacency:
            adjacency[src] = {}
        if tgt not in adjacency:
            adjacency[tgt] = {}
        adjacency[src][tgt] = adjacency[src].get(tgt, 0) + w
        adjacency[tgt][src] = adjacency[tgt].get(src, 0) + w

    # Degree centrality (normalized)
    n = len(all_nodes)
    degree = {node: sum(adjacency.get(node, {}).values()) for node in all_nodes}
    max_degree = max(degree.values()) if degree else 1
    degree_centrality = {k: round(v / max_degree, 4) for k, v in degree.items()}

    # Betweenness centrality (simplified BFS approximation)
    betweenness = {node: 0.0 for node in all_nodes}
    node_list = list(all_nodes)

    for source in node_list[:min(50, len(node_list))]:  # limit for performance
        # BFS from source
        visited = {source: 0}
        queue = [source]
        paths = {source: [[source]]}

        while queue:
            current = queue.pop(0)
            for neighbor in adjacency.get(current, {}):
                if neighbor not in visited:
                    visited[neighbor] = visited[current] + 1
                    queue.append(neighbor)
                    paths[neighbor] = [p + [neighbor] for p in paths[current]]

        # Count paths through each node
        for target, target_paths in paths.items():
            if target == source:
                continue
            all_paths = target_paths
            for path in all_paths:
                for intermediate in path[1:-1]:
                    betweenness[intermediate] += 1.0 / max(len(all_paths), 1)

    max_between = max(betweenness.values()) if betweenness else 1
    betweenness_norm = {k: round(v / max(max_between, 1), 4) for k, v in betweenness.items()}

    # Combine into centrality score
    centrality_scores = {}
    for node in all_nodes:
        dc = degree_centrality.get(node, 0)
        bc = betweenness_norm.get(node, 0)
        centrality_scores[node] = round((dc * 0.6) + (bc * 0.4), 4)

    top_nodes = sorted(centrality_scores.items(), key=lambda x: x[1], reverse=True)[:20]

    return {
        "status": "complete",
        "total_nodes": n,
        "total_edges": len(edges),
        "top_influencers": [
            {
                "handle": handle,
                "centrality_score": score,
                "degree_centrality": degree_centrality.get(handle, 0),
                "betweenness_centrality": betweenness_norm.get(handle, 0),
                "connections": len(adjacency.get(handle, {})),
            }
            for handle, score in top_nodes
        ],
        "platform_filter": platform,
        "days_analyzed": days,
        "analysis_timestamp": datetime.now(timezone.utc).isoformat()
    }

# ═══════════════════════════════════════════════════════════
# THREAT ACTOR PROFILER
# ═══════════════════════════════════════════════════════════

def build_threat_actor_profile(conn, handle: str, platform: str,
                                force_rebuild: bool = False) -> dict:
    """
    Build a comprehensive threat actor profile from all available
    social media intelligence, OSINT pivots, and AI analysis.
    """
    # Check existing profile
    if not force_rebuild:
        existing = conn.execute("""
            SELECT * FROM socint_threat_actors
            WHERE JSON_EXTRACT(handles, '$') LIKE ?
            LIMIT 1
        """, (f"%{handle}%",)).fetchone()
        if existing:
            result = dict(existing)
            for field in ["aliases", "platforms", "handles", "ttps",
                          "targets", "iocs", "ai_profile"]:
                try:
                    result[field] = json.loads(result[field] or "[]")
                except Exception:
                    pass
            return result

    # Gather all intelligence
    posts = conn.execute("""
        SELECT content, timestamp, platform, score, url
        FROM social_posts WHERE author=?
        ORDER BY timestamp DESC LIMIT 200
    """, (handle,)).fetchall()

    iocs = conn.execute("""
        SELECT si.ioc_type, si.ioc_value, COUNT(*) as freq
        FROM social_iocs si
        JOIN social_posts sp ON si.post_id=sp.id
        WHERE sp.author=?
        GROUP BY si.ioc_type, si.ioc_value
        ORDER BY freq DESC LIMIT 30
    """, (handle,)).fetchall()

    ai_results = conn.execute("""
        SELECT analysis_type, result_json, confidence
        FROM socint_ai_results
        WHERE input_ref=? AND platform=?
        ORDER BY created_at DESC
    """, (handle, platform)).fetchall()

    pivot_data = conn.execute("""
        SELECT discovered_assets, threat_actor_match, confidence
        FROM socint_pivot_chains
        WHERE seed_value=?
        ORDER BY created_at DESC LIMIT 1
    """, (handle,)).fetchone()

    # Compile all intelligence
    intel_summary = {
        "post_count": len(posts),
        "iocs": [dict(i) for i in iocs],
        "ai_analyses": [
            {"type": r["analysis_type"], "confidence": r["confidence"]}
            for r in ai_results
        ],
        "pivot_assets": json.loads(pivot_data["discovered_assets"]) if pivot_data else {},
        "sample_posts": [p["content"][:200] for p in posts[:10]],
        "platforms_active": list(set(p["platform"] for p in posts)),
        "first_seen": min((p["timestamp"] for p in posts if p["timestamp"]), default=""),
        "last_seen": max((p["timestamp"] for p in posts if p["timestamp"]), default=""),
    }

    system = (
        "You are an elite threat intelligence analyst. "
        "Build a comprehensive threat actor profile from social media intelligence. "
        "JSON only. Be precise and evidence-based."
    )
    prompt = f"""Build a complete threat actor profile for this social media actor.

HANDLE: {handle} on {platform}
INTELLIGENCE SUMMARY:
{json.dumps(intel_summary, indent=2)[:3000]}

Generate a complete threat actor profile:
{{
  "name": "best name/alias for this actor",
  "aliases": ["all known handles/aliases"],
  "actor_type": "nation_state/cybercriminal/hacktivist/insider/researcher/unknown",
  "motivation": "financial/political/espionage/ideology/notoriety/unknown",
  "sophistication": "low/medium/high/advanced/nation_state",
  "targets": ["what sectors/types of organizations they target"],
  "ttps": ["observed tactics, techniques, procedures — use MITRE format where possible"],
  "capabilities": ["technical capabilities observed"],
  "infrastructure": ["any C2, hosting, or infrastructure patterns"],
  "operational_patterns": {{
    "active_hours": "timezone/schedule pattern",
    "language": "primary operating language",
    "opsec_level": "poor/moderate/good/excellent"
  }},
  "threat_assessment": "overall threat level and why",
  "attribution_confidence": 0.0-1.0,
  "recommended_defenses": ["specific defenses against this actor's TTPs"],
  "associated_campaigns": ["any campaigns they appear linked to"],
  "overall_risk": "low/medium/high/critical"
}}"""

    raw = _ai_query(prompt, system, max_tokens=3000)
    ai_profile = _safe_json(raw)

    actor_id = f"SOCINT-{hashlib.md5(f'{handle}:{platform}'.encode()).hexdigest()[:8].upper()}"

    # Save to DB
    try:
        conn.execute("""
            INSERT OR REPLACE INTO socint_threat_actors
            (actor_id, name, aliases, platforms, handles, ttps, targets,
             motivation, sophistication, first_seen, last_seen, iocs,
             confidence, ai_profile, updated_at)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """, (
            actor_id,
            ai_profile.get("name", handle),
            json.dumps(ai_profile.get("aliases", [handle])),
            json.dumps(intel_summary["platforms_active"]),
            json.dumps([f"{platform}:{handle}"]),
            json.dumps(ai_profile.get("ttps", [])),
            json.dumps(ai_profile.get("targets", [])),
            ai_profile.get("motivation", "unknown"),
            ai_profile.get("sophistication", "unknown"),
            intel_summary["first_seen"],
            intel_summary["last_seen"],
            json.dumps([dict(i) for i in iocs]),
            ai_profile.get("attribution_confidence", 0.0),
            json.dumps(ai_profile),
            datetime.now(timezone.utc).isoformat()
        ))
        conn.commit()
    except Exception as e:
        logger.error(f"threat actor save: {e}")

    ai_profile["actor_id"] = actor_id
    ai_profile["handle"] = handle
    ai_profile["platform"] = platform
    ai_profile["intel_summary"] = intel_summary
    return ai_profile

# ═══════════════════════════════════════════════════════════
# EXPORT ENGINE
# ═══════════════════════════════════════════════════════════

def export_stix(conn, hours_back: int = 24) -> dict:
    """
    Export SOCINT data as STIX 2.1 bundle.
    Includes: threat actors, IOCs, relationships, observed data.
    """
    since = (datetime.now(timezone.utc) - timedelta(hours=hours_back)).isoformat()
    bundle_id = f"bundle--{uuid.uuid4()}"
    objects = []
    identity_id = f"identity--{uuid.uuid4()}"

    # Identity object (V Hunt platform)
    objects.append({
        "type": "identity",
        "spec_version": "2.1",
        "id": identity_id,
        "created": datetime.now(timezone.utc).isoformat(),
        "modified": datetime.now(timezone.utc).isoformat(),
        "name": "V Hunt SOCINT Platform",
        "identity_class": "system"
    })

    # IOC indicators
    iocs = conn.execute("""
        SELECT DISTINCT si.ioc_type, si.ioc_value, si.confidence,
               sp.platform, sp.timestamp
        FROM social_iocs si
        JOIN social_posts sp ON si.post_id=sp.id
        WHERE si.extracted_at >= ?
        AND si.confidence >= 0.7
        ORDER BY si.confidence DESC
        LIMIT 500
    """, (since,)).fetchall()

    ioc_type_map = {
        "ip": "network-traffic",
        "domain": "domain-name",
        "url": "url",
        "sha256": "file",
        "sha1": "file",
        "md5": "file",
        "email": "email-addr",
        "wallet_btc": "cryptocurrency-wallet",
        "wallet_eth": "cryptocurrency-wallet",
    }

    for ioc in iocs:
        stix_type = ioc_type_map.get(ioc["ioc_type"], "indicator")
        indicator_id = f"indicator--{uuid.uuid4()}"

        # Build pattern based on IOC type
        patterns = {
            "ip": f"[network-traffic:dst_ref.type = 'ipv4-addr' AND network-traffic:dst_ref.value = '{ioc['ioc_value']}']",
            "domain": f"[domain-name:value = '{ioc['ioc_value']}']",
            "url": f"[url:value = '{ioc['ioc_value']}']",
            "sha256": f"[file:hashes.SHA-256 = '{ioc['ioc_value']}']",
            "sha1": f"[file:hashes.SHA-1 = '{ioc['ioc_value']}']",
            "md5": f"[file:hashes.MD5 = '{ioc['ioc_value']}']",
            "email": f"[email-addr:value = '{ioc['ioc_value']}']",
        }
        pattern = patterns.get(ioc["ioc_type"],
                               f"[indicator:value = '{ioc['ioc_value']}']")

        objects.append({
            "type": "indicator",
            "spec_version": "2.1",
            "id": indicator_id,
            "created": datetime.now(timezone.utc).isoformat(),
            "modified": datetime.now(timezone.utc).isoformat(),
            "name": f"{ioc['ioc_type'].upper()}: {ioc['ioc_value']}",
            "indicator_types": ["malicious-activity"],
            "pattern": pattern,
            "pattern_type": "stix",
            "valid_from": ioc["timestamp"] or datetime.now(timezone.utc).isoformat(),
            "confidence": int(ioc["confidence"] * 100),
            "labels": [f"socint:{ioc['platform']}"]
        })

    # Threat actors
    actors = conn.execute("""
        SELECT * FROM socint_threat_actors
        WHERE updated_at >= ?
    """, (since,)).fetchall()

    for actor in actors:
        ta_id = f"threat-actor--{uuid.uuid4()}"
        objects.append({
            "type": "threat-actor",
            "spec_version": "2.1",
            "id": ta_id,
            "created": datetime.now(timezone.utc).isoformat(),
            "modified": datetime.now(timezone.utc).isoformat(),
            "name": actor["name"] or actor["actor_id"],
            "aliases": json.loads(actor["aliases"] or "[]"),
            "threat_actor_types": [actor["motivation"] or "unknown"],
            "sophistication": actor["sophistication"] or "unknown",
            "confidence": int((actor["confidence"] or 0) * 100),
        })

    bundle = {
        "type": "bundle",
        "id": bundle_id,
        "spec_version": "2.1",
        "objects": objects
    }

    # Save to file
    filename = f"socint_stix_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    export_path = f"/opt/vhunt/exports/{filename}"
    try:
        with open(export_path, "w") as f:
            json.dump(bundle, f, indent=2)
    except Exception as e:
        logger.error(f"STIX export write: {e}")
        export_path = ""

    conn.execute("""
        INSERT INTO socint_exports (export_type, filename, record_count)
        VALUES (?,?,?)
    """, ("stix_2.1", filename, len(objects)))
    conn.commit()

    return {
        "bundle_id": bundle_id,
        "object_count": len(objects),
        "ioc_count": len(iocs),
        "actor_count": len(actors),
        "filename": filename,
        "export_path": export_path,
        "bundle": bundle
    }

def export_csv(conn, export_type: str = "posts", hours_back: int = 24) -> str:
    """Export SOCINT data as CSV string."""
    since = (datetime.now(timezone.utc) - timedelta(hours=hours_back)).isoformat()
    output = StringIO()

    if export_type == "posts":
        rows = conn.execute("""
            SELECT platform, author, content, url, relevance,
                   sentiment, ioc_count, keyword_hits, timestamp
            FROM social_posts WHERE fetched_at >= ?
            ORDER BY relevance DESC LIMIT 1000
        """, (since,)).fetchall()
        writer = csv.DictWriter(output, fieldnames=[
            "platform", "author", "content", "url", "relevance",
            "sentiment", "ioc_count", "keyword_hits", "timestamp"
        ])
        writer.writeheader()
        for row in rows:
            writer.writerow(dict(row))

    elif export_type == "iocs":
        rows = conn.execute("""
            SELECT si.ioc_type, si.ioc_value, si.confidence,
                   sp.platform, sp.author, si.extracted_at
            FROM social_iocs si
            JOIN social_posts sp ON si.post_id=sp.id
            WHERE si.extracted_at >= ?
            ORDER BY si.confidence DESC LIMIT 5000
        """, (since,)).fetchall()
        writer = csv.DictWriter(output, fieldnames=[
            "ioc_type", "ioc_value", "confidence",
            "platform", "author", "extracted_at"
        ])
        writer.writeheader()
        for row in rows:
            writer.writerow(dict(row))

    elif export_type == "alerts":
        rows = conn.execute("""
            SELECT alert_type, platform, keyword, summary, severity, created_at
            FROM social_alerts WHERE created_at >= ?
            ORDER BY created_at DESC LIMIT 500
        """, (since,)).fetchall()
        writer = csv.DictWriter(output, fieldnames=[
            "alert_type", "platform", "keyword", "summary", "severity", "created_at"
        ])
        writer.writeheader()
        for row in rows:
            writer.writerow(dict(row))

    csv_data = output.getvalue()
    filename = f"socint_{export_type}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"

    conn.execute("""
        INSERT INTO socint_exports (export_type, filename, record_count)
        VALUES (?,?,?)
    """, (f"csv_{export_type}", filename, csv_data.count("\n")))
    conn.commit()

    return csv_data

def export_misp_json(conn, hours_back: int = 24) -> dict:
    """Export IOCs in MISP event format for direct import."""
    since = (datetime.now(timezone.utc) - timedelta(hours=hours_back)).isoformat()

    iocs = conn.execute("""
        SELECT si.ioc_type, si.ioc_value, si.confidence, sp.platform, sp.timestamp
        FROM social_iocs si
        JOIN social_posts sp ON si.post_id=sp.id
        WHERE si.extracted_at >= ?
        AND si.confidence >= 0.7
        ORDER BY si.confidence DESC LIMIT 500
    """, (since,)).fetchall()

    misp_type_map = {
        "ip": "ip-dst", "domain": "domain", "url": "url",
        "sha256": "sha256", "sha1": "sha1", "md5": "md5",
        "email": "email-src", "wallet_btc": "btc",
        "wallet_eth": "cryptocurrency-address",
        "cve": "vulnerability"
    }

    attributes = []
    for ioc in iocs:
        misp_type = misp_type_map.get(ioc["ioc_type"], "other")
        attributes.append({
            "type": misp_type,
            "value": ioc["ioc_value"],
            "to_ids": True,
            "comment": f"Source: {ioc['platform']} | Confidence: {ioc['confidence']:.2f}",
            "timestamp": ioc["timestamp"] or datetime.now(timezone.utc).isoformat(),
        })

    event = {
        "Event": {
            "info": f"V Hunt SOCINT Export — {datetime.now().strftime('%Y-%m-%d %H:%M')}",
            "date": datetime.now().strftime("%Y-%m-%d"),
            "threat_level_id": "2",
            "analysis": "1",
            "distribution": "0",
            "Attribute": attributes
        }
    }

    filename = f"socint_misp_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    conn.execute(
        "INSERT INTO socint_exports (export_type, filename, record_count) VALUES (?,?,?)",
        ("misp", filename, len(attributes))
    )
    conn.commit()

    return event

# ═══════════════════════════════════════════════════════════
# BACKGROUND SCHEDULER
# ═══════════════════════════════════════════════════════════

_scheduler_running = False
_scheduler_thread = None

def _run_collector_job(platforms: list = None):
    """Scheduled collector job — runs all platform collectors."""
    start = time.time()
    conn = get_db()
    errors = []
    total_saved = 0

    try:
        from socint_collector import run_all_collectors, init_db
        init_db()
        results = run_all_collectors(conn, platforms=platforms)
        summary = results.get("summary", {})
        total_saved = summary.get("total_saved", 0)

        # Run serendipity scan after collecting
        try:
            from socint_ai import serendipity_scan, detect_silence, predict_flash_event
            serendipity_scan(conn, hours=3)
            detect_silence(conn)
            predict_flash_event(conn, hours_back=6)
        except Exception as e:
            errors.append(f"ai_scan: {str(e)[:80]}")

    except Exception as e:
        errors.append(f"collector: {str(e)[:120]}")
    finally:
        duration = round(time.time() - start, 2)
        try:
            conn.execute("""
                INSERT INTO socint_scheduler_log
                (job_name, status, records_collected, duration_seconds, errors)
                VALUES (?,?,?,?,?)
            """, (
                f"collect_{'_'.join(platforms or ['all'])}",
                "error" if errors else "success",
                total_saved,
                duration,
                json.dumps(errors)
            ))
            conn.commit()
        except Exception:
            pass
        conn.close()

def start_scheduler():
    """Start the background collection scheduler."""
    global _scheduler_running, _scheduler_thread

    if _scheduler_running:
        return {"status": "already_running"}

    # Schedule collection jobs
    schedule.every(30).minutes.do(_run_collector_job,
                                   platforms=["rss", "paste"])
    schedule.every(1).hours.do(_run_collector_job,
                                platforms=["reddit", "mastodon", "bluesky"])
    schedule.every(2).hours.do(_run_collector_job,
                                platforms=["telegram", "youtube", "twitter", "discord"])
    schedule.every(6).hours.do(_run_collector_job,
                                platforms=None)  # full scan

    def _scheduler_loop():
        while _scheduler_running:
            schedule.run_pending()
            time.sleep(60)

    _scheduler_running = True
    _scheduler_thread = threading.Thread(target=_scheduler_loop, daemon=True)
    _scheduler_thread.start()

    logger.info("[SOCINT] Background scheduler started")
    return {"status": "started", "jobs": len(schedule.jobs)}

def stop_scheduler():
    """Stop the background scheduler."""
    global _scheduler_running
    _scheduler_running = False
    schedule.clear()
    return {"status": "stopped"}

def get_scheduler_status(conn) -> dict:
    """Get scheduler status and recent job history."""
    logs = conn.execute("""
        SELECT job_name, status, records_collected, duration_seconds, errors, run_at
        FROM socint_scheduler_log
        ORDER BY run_at DESC LIMIT 20
    """).fetchall()

    return {
        "running": _scheduler_running,
        "jobs_scheduled": len(schedule.jobs),
        "next_runs": [str(job.next_run) for job in schedule.jobs[:5]],
        "recent_logs": [dict(r) for r in logs]
    }

# ═══════════════════════════════════════════════════════════
# INTEGRATION HOOKS — V Hunt existing modules
# ═══════════════════════════════════════════════════════════

def sync_iocs_to_vhunt(conn, min_confidence: float = 0.8,
                        hours_back: int = 24) -> dict:
    """
    Sync high-confidence SOCINT IOCs to V Hunt main iocs table.
    Called automatically by scheduler, also callable manually.
    """
    since = (datetime.now(timezone.utc) - timedelta(hours=hours_back)).isoformat()

    pending = conn.execute("""
        SELECT si.id, si.ioc_type, si.ioc_value, si.confidence,
               sp.platform, sp.timestamp, sp.author
        FROM social_iocs si
        JOIN social_posts sp ON si.post_id=sp.id
        WHERE si.imported_to_iocs=0
        AND si.confidence >= ?
        AND si.extracted_at >= ?
        AND si.ioc_type IN ('ip', 'domain', 'sha256', 'sha1', 'md5', 'cve', 'url')
        ORDER BY si.confidence DESC
        LIMIT 500
    """, (min_confidence, since)).fetchall()

    imported = 0
    skipped  = 0

    for row in pending:
        try:
            conn.execute("""
                INSERT OR IGNORE INTO iocs
                (type, value, source, severity, confidence,
                 first_seen, last_seen, tags)
                VALUES (?,?,?,?,?,?,?,?)
            """, (
                row["ioc_type"],
                row["ioc_value"],
                f"socint:{row['platform']}",
                "high" if row["confidence"] >= 0.9 else "medium",
                row["confidence"],
                row["timestamp"] or datetime.now(timezone.utc).isoformat(),
                datetime.now(timezone.utc).isoformat(),
                f"socint,{row['platform']},auto_import"
            ))
            conn.execute(
                "UPDATE social_iocs SET imported_to_iocs=1 WHERE id=?",
                (row["id"],)
            )
            imported += 1
        except Exception:
            skipped += 1

    conn.commit()
    return {
        "imported": imported,
        "skipped": skipped,
        "total_pending": len(pending),
        "min_confidence": min_confidence
    }

def sync_actors_to_vhunt(conn) -> dict:
    """
    Sync SOCINT-profiled threat actors to V Hunt threat_actors table
    (if it exists and has been seeded).
    """
    actors = conn.execute("""
        SELECT * FROM socint_threat_actors
        WHERE confidence >= 0.5
        ORDER BY updated_at DESC LIMIT 100
    """).fetchall()

    synced = 0
    for actor in actors:
        try:
            conn.execute("""
                INSERT OR IGNORE INTO threat_actors
                (name, aliases, motivation, sophistication,
                 first_seen, last_seen, description, source)
                VALUES (?,?,?,?,?,?,?,?)
            """, (
                actor["name"] or actor["actor_id"],
                actor["aliases"] or "[]",
                actor["motivation"] or "unknown",
                actor["sophistication"] or "unknown",
                actor["first_seen"] or "",
                actor["last_seen"] or "",
                f"SOCINT-profiled actor | Confidence: {actor['confidence']:.2f}",
                "socint"
            ))
            synced += 1
        except Exception:
            pass

    conn.commit()
    return {"synced": synced, "total_actors": len(actors)}

def get_socint_dashboard_stats(conn) -> dict:
    """
    Get stats for SOCINT dashboard widget / V Hunt main dashboard.
    """
    now = datetime.now(timezone.utc)
    h24 = (now - timedelta(hours=24)).isoformat()
    h1  = (now - timedelta(hours=1)).isoformat()

    stats = {}

    # Post stats
    post_counts = conn.execute("""
        SELECT platform, COUNT(*) as count
        FROM social_posts WHERE fetched_at >= ?
        GROUP BY platform
    """, (h24,)).fetchall()
    stats["posts_24h"] = {r["platform"]: r["count"] for r in post_counts}
    stats["total_posts_24h"] = sum(stats["posts_24h"].values())

    # IOC stats
    ioc_row = conn.execute("""
        SELECT COUNT(*) as total, AVG(confidence) as avg_conf
        FROM social_iocs WHERE extracted_at >= ?
    """, (h24,)).fetchone()
    stats["iocs_24h"] = ioc_row["total"] if ioc_row else 0
    stats["avg_ioc_confidence"] = round(ioc_row["avg_conf"] or 0, 3) if ioc_row else 0

    # Alert stats
    alert_row = conn.execute("""
        SELECT COUNT(*) as total,
               SUM(CASE WHEN severity='critical' THEN 1 ELSE 0 END) as critical,
               SUM(CASE WHEN severity='high' THEN 1 ELSE 0 END) as high
        FROM social_alerts WHERE created_at >= ? AND acknowledged=0
    """, (h24,)).fetchone()
    stats["unacked_alerts"] = alert_row["total"] if alert_row else 0
    stats["critical_alerts"] = alert_row["critical"] if alert_row else 0
    stats["high_alerts"] = alert_row["high"] if alert_row else 0

    # Live pulse (last hour)
    pulse_row = conn.execute(
        "SELECT COUNT(*) as c FROM social_posts WHERE fetched_at >= ?", (h1,)
    ).fetchone()
    stats["posts_last_hour"] = pulse_row["c"] if pulse_row else 0

    # Keyword hit counts
    top_kw = conn.execute("""
        SELECT keyword, hit_count FROM social_keywords
        WHERE active=1 ORDER BY hit_count DESC LIMIT 10
    """).fetchall()
    stats["top_keywords"] = [dict(r) for r in top_kw]

    # Silence alerts active
    silence_count = conn.execute(
        "SELECT COUNT(*) as c FROM socint_silence_alerts"
        " WHERE created_at >= ?", (h24,)
    ).fetchone()
    stats["silence_alerts_24h"] = silence_count["c"] if silence_count else 0

    # Flash event predictions
    flash_count = conn.execute(
        "SELECT COUNT(*) as c FROM socint_flash_events"
        " WHERE created_at >= ? AND status='predicted'", (h24,)
    ).fetchone()
    stats["flash_predictions_24h"] = flash_count["c"] if flash_count else 0

    # Scheduler status
    stats["scheduler_running"] = _scheduler_running

    # Platform status
    platform_status = []
    configured_platforms = []
    if os.environ.get("REDDIT_CLIENT_ID"):
        configured_platforms.append("reddit")
    if os.environ.get("TELEGRAM_API_ID"):
        configured_platforms.append("telegram")
    if os.environ.get("MASTODON_ACCESS_TOKEN"):
        configured_platforms.append("mastodon")
    if os.environ.get("BSKY_HANDLE"):
        configured_platforms.append("bluesky")
    if os.environ.get("TWITTER_BEARER_TOKEN"):
        configured_platforms.append("twitter")
    if os.environ.get("DISCORD_BOT_TOKEN"):
        configured_platforms.append("discord")
    if os.environ.get("YOUTUBE_API_KEY"):
        configured_platforms.append("youtube")

    configured_platforms += ["rss", "paste", "linkedin"]  # always available
    stats["configured_platforms"] = configured_platforms
    stats["platform_count"] = len(configured_platforms)

    return stats

# ═══════════════════════════════════════════════════════════
# QUERY HELPERS
# ═══════════════════════════════════════════════════════════

def get_threat_actors(conn, limit: int = 50) -> list:
    rows = conn.execute("""
        SELECT * FROM socint_threat_actors
        ORDER BY confidence DESC, updated_at DESC LIMIT ?
    """, (limit,)).fetchall()
    results = []
    for r in rows:
        d = dict(r)
        for field in ["aliases", "platforms", "handles", "ttps",
                      "targets", "iocs", "ai_profile"]:
            try:
                d[field] = json.loads(d[field] or "[]")
            except Exception:
                pass
        results.append(d)
    return results

def get_pivot_chains(conn, limit: int = 20) -> list:
    rows = conn.execute("""
        SELECT * FROM socint_pivot_chains
        ORDER BY created_at DESC LIMIT ?
    """, (limit,)).fetchall()
    results = []
    for r in rows:
        d = dict(r)
        for field in ["pivot_chain", "discovered_assets"]:
            try:
                d[field] = json.loads(d[field] or "{}")
            except Exception:
                pass
        results.append(d)
    return results

def get_exports(conn, limit: int = 20) -> list:
    rows = conn.execute("""
        SELECT * FROM socint_exports ORDER BY created_at DESC LIMIT ?
    """, (limit,)).fetchall()
    return [dict(r) for r in rows]

def get_silence_alerts(conn, limit: int = 20) -> list:
    rows = conn.execute("""
        SELECT * FROM socint_silence_alerts
        ORDER BY created_at DESC LIMIT ?
    """, (limit,)).fetchall()
    return [dict(r) for r in rows]

def get_flash_events(conn, limit: int = 20) -> list:
    rows = conn.execute("""
        SELECT * FROM socint_flash_events
        ORDER BY created_at DESC LIMIT ?
    """, (limit,)).fetchall()
    results = []
    for r in rows:
        d = dict(r)
        for field in ["signal_sources", "trigger_keywords"]:
            try:
                d[field] = json.loads(d[field] or "[]")
            except Exception:
                pass
        results.append(d)
    return results

def search_posts(conn, query: str, platform: str = None,
                 limit: int = 100) -> list:
    base = """
        SELECT * FROM social_posts
        WHERE content LIKE ?
    """
    params = [f"%{query}%"]
    if platform:
        base += " AND platform=?"
        params.append(platform)
    base += " ORDER BY relevance DESC, fetched_at DESC LIMIT ?"
    params.append(limit)
    rows = conn.execute(base, params).fetchall()
    return [dict(r) for r in rows]

# ─────────────────────────────────────────────
# INIT
# ─────────────────────────────────────────────
if __name__ == "__main__":
    init_advanced_db()
    print("[SOCINT ADVANCED] DB initialized")
    conn = get_db()
    stats = get_socint_dashboard_stats(conn)
    print("[SOCINT ADVANCED] Dashboard stats:", json.dumps(stats, indent=2))
    conn.close()
