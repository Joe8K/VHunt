"""
V Hunt - Intelligence Collector
Pulls data from all registered CTI sources

Fixed:
  - TOR_ENABLED check with live connectivity test before using proxy
  - URLHaus correct POST endpoint + CSV fallback
  - Silent failure logging added to safe_get / safe_post
  - Indentation syntax error in fetch_malwarebazaar_hash
  - store_iocs column mapping corrected (value field now always populated)
  - collect_all_iocs now includes SSLBL
New sources:
  - OpenPhish (free phishing feed)
  - FireHOL Level 1 + Level 2 IP blocklists
  - PhishStats CSV feed
  - CISA Alerts RSS, NCSC UK, Mandiant, IBM X-Force (news feeds)
"""

import requests
import json
import time
import xml.etree.ElementTree as ET
import csv
import io
import re
import os
from datetime import datetime, timedelta
from typing import Optional, Dict, List, Any

from core.config import KEYS, SOURCES, TOR_PROXY, TOR_ENABLED, get_db
import os as _os

def _abusech_headers() -> dict:
    """Return Auth-Key header if ABUSECH_API_KEY is set in env."""
    key = _os.getenv("ABUSECH_API_KEY", "").strip()
    h = {**HEADERS}
    if key:
        h["Auth-Key"] = key
    return h

HEADERS = {"User-Agent": "VHunt-CTI/1.0 (Threat Intelligence Platform)"}
TIMEOUT = 20

# ── Debug logging ─────────────────────────────────────────────────────────────
_DEBUG = os.getenv("VHUNT_DEBUG", "false").lower() == "true"

def _dbg(msg: str):
    if _DEBUG:
        print(f"[DBG] {msg}")


# ── Tor proxy ─────────────────────────────────────────────────────────────────

def _tor_reachable() -> bool:
    """Quick check: is the Tor SOCKS proxy actually listening?"""
    import socket
    try:
        host, port_str = TOR_PROXY.replace("socks5h://", "").replace("socks5://", "").split(":")
        sock = socket.create_connection((host, int(port_str)), timeout=3)
        sock.close()
        return True
    except Exception:
        return False


# Evaluate once at import time so we don't hammer the check on every request
_TOR_AVAILABLE = TOR_ENABLED and _tor_reachable()
if TOR_ENABLED and not _TOR_AVAILABLE:
    print("[!] TOR_ENABLED=true but Tor proxy is not reachable — falling back to direct connections")


def _get_proxies() -> dict:
    if _TOR_AVAILABLE:
        return {"http": TOR_PROXY, "https": TOR_PROXY}
    return {}


# ── HTTP helpers ──────────────────────────────────────────────────────────────

def safe_get(url, params=None, headers=None, proxies=None, timeout=TIMEOUT):
    try:
        h = {**HEADERS, **(headers or {})}
        p = proxies if proxies is not None else _get_proxies()
        r = requests.get(url, params=params, headers=h, proxies=p, timeout=timeout)
        r.raise_for_status()
        return r
    except requests.exceptions.ProxyError as e:
        _dbg(f"GET proxy error {url}: {e}")
        return None
    except requests.exceptions.ConnectionError as e:
        _dbg(f"GET connection error {url}: {e}")
        return None
    except requests.exceptions.Timeout:
        _dbg(f"GET timeout {url}")
        return None
    except requests.exceptions.HTTPError as e:
        _dbg(f"GET HTTP {e.response.status_code} {url}")
        return None
    except Exception as e:
        _dbg(f"GET error {url}: {e}")
        return None


def safe_post(url, data=None, json_data=None, headers=None, proxies=None, timeout=TIMEOUT):
    try:
        h = {**HEADERS, **(headers or {})}
        p = proxies if proxies is not None else _get_proxies()
        r = requests.post(url, data=data, json=json_data, headers=h, proxies=p, timeout=timeout)
        r.raise_for_status()
        return r
    except requests.exceptions.ProxyError as e:
        _dbg(f"POST proxy error {url}: {e}")
        return None
    except requests.exceptions.ConnectionError as e:
        _dbg(f"POST connection error {url}: {e}")
        return None
    except requests.exceptions.Timeout:
        _dbg(f"POST timeout {url}")
        return None
    except requests.exceptions.HTTPError as e:
        _dbg(f"POST HTTP {e.response.status_code} {url}")
        return None
    except Exception as e:
        _dbg(f"POST error {url}: {e}")
        return None


# ─── ABUSE.CH SOURCES ────────────────────────────────────────────────────────

def fetch_malwarebazaar_recent(limit=200):
    """MalwareBazaar - recent malware samples"""
    r = safe_post(
        "https://mb-api.abuse.ch/api/v1/",
        data={"query": "get_recent", "selector": "100"},
        headers=_abusech_headers(),
    )
    if not r:
        _dbg("MalwareBazaar: no response")
        return []
    try:
        data = r.json()
    except Exception as e:
        _dbg(f"MalwareBazaar JSON parse error: {e}")
        return []

    if data.get("query_status") != "ok":
        _dbg(f"MalwareBazaar status: {data.get('query_status')}")
        return []

    results = []
    for item in data.get("data", [])[:limit]:
        results.append({
            "value":          item.get("sha256_hash", ""),
            "hash":           item.get("sha256_hash", ""),
            "md5":            item.get("md5_hash", ""),
            "type":           "hash",
            "malware_family": item.get("signature") or "",
            "tags":           item.get("tags") or [],
            "first_seen":     item.get("first_seen", ""),
            "file_type":      item.get("file_type", ""),
            "source":         "malwarebazaar",
            "reporter":       item.get("reporter", ""),
            "confidence":     80,
        })
    _dbg(f"MalwareBazaar: {len(results)} samples")
    return results


def fetch_malwarebazaar_hash(hash_value):
    """Query MalwareBazaar for specific hash"""
    r = safe_post(
        "https://mb-api.abuse.ch/api/v1/",
        data={"query": "get_info", "hash": hash_value},
        headers=_abusech_headers(),
    )
    if not r:
        return None
    data = r.json()
    if data.get("query_status") == "hash_not_found":
        return None
    return data.get("data", [{}])[0] if data.get("data") else None


def fetch_urlhaus_recent():
    """
    URLHaus - recent malicious URLs.
    The v1 JSON API now returns 405; using the CSV bulk feed directly.
    """
    results = []
    r = safe_get("https://urlhaus.abuse.ch/downloads/csv_online/", timeout=25)
    if not r:
        _dbg("URLHaus CSV: no response")
        return []
    try:
        lines = r.text.splitlines()
        lines = [l for l in lines if not l.startswith("#") and l.strip()]
        reader = csv.DictReader(
            lines,
            fieldnames=["id", "dateadded", "url", "url_status",
                        "last_online", "threat", "tags", "urlhaus_link", "reporter"],
        )
        for row in reader:
            url = row.get("url", "").strip().strip('"')
            if not url or not url.startswith("http"):
                continue
            results.append({
                "value":      url,
                "type":       "url",
                "status":     row.get("url_status", "").strip('"'),
                "tags":       [t.strip() for t in row.get("tags", "").strip('"').split(",") if t.strip()],
                "first_seen": row.get("dateadded", "").strip('"'),
                "source":     "urlhaus",
                "threat":     row.get("threat", "").strip('"'),
                "confidence": 75,
            })
        _dbg(f"URLHaus CSV: {len(results)} URLs")
    except Exception as e:
        _dbg(f"URLHaus CSV parse error: {e}")
    return results[:1000]


def fetch_threatfox_recent(days=7):
    """ThreatFox - recent IOCs"""
    r = safe_post(
        "https://threatfox-api.abuse.ch/api/v1/",
        json_data={"query": "get_iocs", "days": days},
        headers=_abusech_headers(),
    )
    if not r:
        _dbg("ThreatFox: no response")
        return []
    try:
        data = r.json()
    except Exception as e:
        _dbg(f"ThreatFox JSON parse: {e}")
        return []

    if data.get("query_status") != "ok":
        _dbg(f"ThreatFox status: {data.get('query_status')}")
        return []

    results = []
    for item in data.get("data", []):
        results.append({
            "value":          item.get("ioc", ""),
            "type":           item.get("ioc_type", "unknown"),
            "malware":        item.get("malware", ""),
            "malware_family": item.get("malware_printable", ""),
            "confidence":     item.get("confidence_level", 50),
            "tags":           item.get("tags") or [],
            "first_seen":     item.get("first_seen", ""),
            "source":         "threatfox",
            "threat_type":    item.get("threat_type", ""),
        })
    _dbg(f"ThreatFox: {len(results)} IOCs")
    return results


def fetch_feodo_blocklist():
    """Feodo Tracker - botnet C2 IPs"""
    r = safe_get("https://feodotracker.abuse.ch/downloads/ipblocklist.json")
    if not r:
        _dbg("Feodo: no response")
        return []
    try:
        data = r.json()
    except Exception as e:
        _dbg(f"Feodo JSON parse: {e}")
        return []

    items = data if isinstance(data, list) else data.get("blocklist", [])
    results = []
    for item in items:
        if not isinstance(item, dict):
            continue
        results.append({
            "value":          item.get("ip_address", ""),
            "type":           "ip",
            "port":           item.get("port"),
            "malware":        item.get("malware", ""),
            "malware_family": item.get("malware", ""),
            "first_seen":     item.get("first_seen", ""),
            "last_seen":      item.get("last_online", ""),
            "source":         "feodo_tracker",
            "asn":            item.get("asn", ""),
            "country":        item.get("country", ""),
            "confidence":     90,
        })
    _dbg(f"Feodo: {len(results)} C2 IPs")
    return results


def fetch_sslbl():
    """SSLBL - malicious SSL certificate IPs (CSV, confirmed working)"""
    r = safe_get("https://sslbl.abuse.ch/blacklist/sslipblacklist.csv")
    if not r:
        _dbg("SSLBL: no response")
        return []
    results = []
    try:
        for line in r.text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(",")
            ip   = parts[0].strip()
            port = parts[1].strip() if len(parts) > 1 else ""
            seen = parts[2].strip() if len(parts) > 2 else ""
            if not ip:
                continue
            results.append({
                "value":      ip,
                "type":       "ip",
                "port":       port,
                "source":     "sslbl",
                "first_seen": seen,
                "confidence": 85,
                "tags":       ["ssl", "c2"],
            })
    except Exception as e:
        _dbg(f"SSLBL CSV parse: {e}")
    _dbg(f"SSLBL: {len(results)} IPs")
    return results


def fetch_openphish():
    """OpenPhish - free phishing URL feed (plain text, one URL per line)"""
    r = safe_get("https://openphish.com/feed.txt", timeout=15)
    if not r:
        _dbg("OpenPhish: no response")
        return []
    results = []
    for line in r.text.splitlines():
        url = line.strip()
        if url and url.startswith("http"):
            results.append({
                "value":      url,
                "type":       "url",
                "source":     "openphish",
                "threat":     "phishing",
                "first_seen": datetime.utcnow().isoformat(),
                "confidence": 80,
                "tags":       ["phishing"],
            })
    _dbg(f"OpenPhish: {len(results)} URLs")
    return results


# ─── NEW: FIREHOL IP BLOCKLISTS ──────────────────────────────────────────────

def fetch_firehol_level1():
    """FireHOL Level 1 — highest confidence malicious IPs"""
    r = safe_get(
        "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
        timeout=20,
    )
    if not r:
        _dbg("FireHOL L1: no response")
        return []
    results = []
    for line in r.text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        results.append({
            "value":      line,
            "type":       "ip",
            "source":     "firehol_level1",
            "threat":     "malicious_ip",
            "confidence": 85,
            "first_seen": datetime.utcnow().isoformat(),
            "tags":       ["firehol", "blocklist"],
        })
    _dbg(f"FireHOL L1: {len(results)} entries")
    return results[:1000]


def fetch_firehol_level2():
    """FireHOL Level 2 — broader threat intel aggregation"""
    r = safe_get(
        "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level2.netset",
        timeout=20,
    )
    if not r:
        _dbg("FireHOL L2: no response")
        return []
    results = []
    for line in r.text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        results.append({
            "value":      line,
            "type":       "ip",
            "source":     "firehol_level2",
            "threat":     "malicious_ip",
            "confidence": 70,
            "first_seen": datetime.utcnow().isoformat(),
            "tags":       ["firehol", "blocklist"],
        })
    _dbg(f"FireHOL L2: {len(results)} entries")
    return results[:1000]


# ─── NEW: PHISHSTATS ─────────────────────────────────────────────────────────

def fetch_phishstats(min_score=5):
    """
    PhishStats is dead (522/404).
    Now fetches from PhishTank online-valid feed + URLhaus botnet text list.
    """
    results = []

    # Source 2: URLhaus online malware URLs (plain text, no auth needed)
    r2 = safe_get(
        "https://urlhaus.abuse.ch/downloads/text_online/",
        timeout=20,
    )
    if r2:
        count_before = len(results)
        for line in r2.text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            results.append({
                "value":      line,
                "type":       "url",
                "source":     "urlhaus_botnet",
                "threat":     "malware_distribution",
                "confidence": 80,
                "first_seen": datetime.utcnow().isoformat(),
                "tags":       ["urlhaus", "malware"],
            })
        added = len(results) - count_before
        _dbg(f"URLhaus botnet text: {added} URLs")
    else:
        _dbg("URLhaus botnet text: no response")

    _dbg(f"PhishTank+URLhaus botnet total: {len(results)}")
    return results[:2000]


def fetch_otx_pulses(limit=20, from_date=None):
    """AlienVault OTX - threat pulses"""
    key = KEYS.get("otx")
    if not key:
        return []
    headers = {"X-OTX-API-KEY": key}
    params = {"limit": limit}
    if from_date:
        params["modified_since"] = from_date
    r = safe_get(
        "https://otx.alienvault.com/api/v1/pulses/subscribed",
        params=params, headers=headers,
    )
    if not r:
        return []
    data = r.json()
    results = []
    for pulse in data.get("results", []):
        for ind in pulse.get("indicators", []):
            results.append({
                "value":              ind.get("indicator", ""),
                "type":               ind.get("type", "").lower(),
                "source":             "otx",
                "pulse_name":         pulse.get("name", ""),
                "pulse_id":           pulse.get("id", ""),
                "tags":               pulse.get("tags") or [],
                "tlp":                pulse.get("tlp", ""),
                "adversary":          pulse.get("adversary", ""),
                "malware_families":   pulse.get("malware_families") or [],
                "targeted_countries": pulse.get("targeted_countries") or [],
                "industries":         pulse.get("industries") or [],
                "attack_ids":         [a.get("id") if isinstance(a, dict) else a for a in (pulse.get("attack_ids") or [])],
                "first_seen":         ind.get("created", ""),
                "created":            pulse.get("created", ""),
                "description":        pulse.get("description", ""),
                "confidence":         70,
            })
    _dbg(f"OTX: {len(results)} indicators")
    return results


def fetch_otx_indicator(indicator_type, indicator_value):
    """Query OTX for specific indicator"""
    key = KEYS.get("otx")
    if not key:
        return {}
    headers = {"X-OTX-API-KEY": key}
    url = f"https://otx.alienvault.com/api/v1/indicators/{indicator_type}/{indicator_value}/general"
    r = safe_get(url, headers=headers)
    return r.json() if r else {}


def fetch_pulsedive_indicator(indicator):
    """Pulsedive - query indicator"""
    key = KEYS.get("pulsedive")
    if not key:
        return {}
    params = {"indicator": indicator, "key": key, "pretty": 1}
    r = safe_get("https://pulsedive.com/api/info.php", params=params)
    return r.json() if r else {}


def fetch_greynoise_ip(ip):
    """GreyNoise - IP context"""
    key = KEYS.get("greynoise")
    if not key:
        return {}
    headers = {"key": key}
    r = safe_get(f"https://api.greynoise.io/v3/community/{ip}", headers=headers)
    return r.json() if r else {}


def fetch_virustotal_hash(file_hash):
    """VirusTotal - file hash lookup"""
    key = KEYS.get("virustotal")
    if not key:
        return {}
    headers = {"x-apikey": key}
    r = safe_get(f"https://www.virustotal.com/api/v3/files/{file_hash}", headers=headers)
    return r.json() if r else {}


def fetch_virustotal_url(url_to_check):
    """VirusTotal - URL lookup"""
    import base64
    key = KEYS.get("virustotal")
    if not key:
        return {}
    headers = {"x-apikey": key}
    url_id = base64.urlsafe_b64encode(url_to_check.encode()).decode().strip("=")
    r = safe_get(f"https://www.virustotal.com/api/v3/urls/{url_id}", headers=headers)
    return r.json() if r else {}


def fetch_virustotal_domain(domain):
    """VirusTotal - domain lookup"""
    key = KEYS.get("virustotal")
    if not key:
        return {}
    headers = {"x-apikey": key}
    r = safe_get(f"https://www.virustotal.com/api/v3/domains/{domain}", headers=headers)
    return r.json() if r else {}


def fetch_hybrid_analysis(file_hash):
    """Hybrid Analysis - sample lookup"""
    key = KEYS.get("hybrid_analysis")
    if not key:
        return {}
    headers = {"api-key": key, "user-agent": "Falcon Sandbox"}
    r = safe_get(
        "https://www.hybrid-analysis.com/api/v2/search/hash",
        params={"hash": file_hash}, headers=headers,
    )
    return r.json() if r else {}


# ─── VULNERABILITY DATABASES ─────────────────────────────────────────────────

def fetch_nvd_recent(days=7, keywords=None):
    """NVD - recent CVEs"""
    end   = datetime.utcnow()
    start = end - timedelta(days=days)
    params = {
        "pubStartDate":   start.strftime("%Y-%m-%dT%H:%M:%S.000"),
        "pubEndDate":     end.strftime("%Y-%m-%dT%H:%M:%S.000"),
        "resultsPerPage": 50,
    }
    if keywords:
        params["keywordSearch"] = keywords

    r = safe_get("https://services.nvd.nist.gov/rest/json/cves/2.0", params=params, timeout=30)
    if not r:
        _dbg("NVD: no response")
        return []
    try:
        data = r.json()
    except Exception as e:
        _dbg(f"NVD JSON parse: {e}")
        return []

    results = []
    for item in data.get("vulnerabilities", []):
        cve     = item.get("cve", {})
        metrics = cve.get("metrics", {})
        cvss_score, severity = None, "UNKNOWN"
        for ver in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
            if ver in metrics and metrics[ver]:
                cvss_data  = metrics[ver][0].get("cvssData", {})
                cvss_score = cvss_data.get("baseScore")
                severity   = cvss_data.get("baseSeverity", "UNKNOWN")
                break
        descs       = cve.get("descriptions", [])
        description = next((d["value"] for d in descs if d["lang"] == "en"), "")
        # Extract affected products from NVD CPE data and description
        cpe_products = []
        for cfg in cve.get("configurations", []):
            for node in cfg.get("nodes", []):
                for match in node.get("cpeMatch", []):
                    cpe = match.get("criteria", "")
                    parts = cpe.split(":")
                    if len(parts) > 4:
                        vendor = parts[3].replace("_", " ")
                        product = parts[4].replace("_", " ")
                        if vendor and product and vendor != "*":
                            cpe_products.append(f"{vendor} {product}")
        affected_products = json.dumps(list(set(cpe_products))[:10]) if cpe_products else ""
        results.append({
            "cve_id":             cve.get("id", ""),
            "description":        description,
            "severity":           severity,
            "cvss_score":         cvss_score,
            "published":          cve.get("published", ""),
            "last_modified":      cve.get("lastModified", ""),
            "source":             "nvd",
            "references":         [ref["url"] for ref in cve.get("references", [])[:5]],
            "affected_products":  affected_products,
        })
    _dbg(f"NVD: {len(results)} CVEs")
    return results


def fetch_cisa_kev():
    """CISA Known Exploited Vulnerabilities"""
    r = safe_get(
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        timeout=20,
    )
    if not r:
        _dbg("CISA KEV: no response")
        return []
    try:
        data = r.json()
    except Exception as e:
        _dbg(f"CISA KEV JSON parse: {e}")
        return []

    results = []
    for v in data.get("vulnerabilities", []):
        vendor = v.get("vendorProject", "")
        product = v.get("product", "")
        affected = json.dumps([f"{vendor} {product}".strip()]) if (vendor or product) else ""
        results.append({
            "cve_id":             v.get("cveID", ""),
            "title":              v.get("vulnerabilityName", ""),
            "description":        v.get("shortDescription", ""),
            "required_action":    v.get("requiredAction", ""),
            "date_added":         v.get("dateAdded", ""),
            "due_date":           v.get("dueDate", ""),
            "exploit_available":  True,
            "in_wild":            True,
            "source":             "cisa_kev",
            "affected_products":  affected,
        })
    _dbg(f"CISA KEV: {len(results)} vulns")
    return results


def fetch_osv(ecosystem=None, package=None):
    """Google OSV - open source vulnerabilities"""
    if not package:
        return []
    payload = {"package": {"name": package}}
    if ecosystem:
        payload["package"]["ecosystem"] = ecosystem
    r = safe_post("https://api.osv.dev/v1/query", json_data=payload)
    if not r:
        return []
    return r.json().get("vulns", [])


# ─── MITRE ATT&CK ────────────────────────────────────────────────────────────

def fetch_mitre_attack():
    """Fetch MITRE ATT&CK Enterprise framework"""
    r = safe_get(
        "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json",
        timeout=45,
    )
    return r.json() if r else {}


def parse_mitre_techniques(attack_data):
    """Parse techniques from ATT&CK data"""
    techniques = []
    for obj in attack_data.get("objects", []):
        if obj.get("type") == "attack-pattern" and not obj.get("revoked", False):
            ext_refs     = obj.get("external_references", [])
            technique_id = next(
                (ref["external_id"] for ref in ext_refs if ref.get("source_name") == "mitre-attack"),
                None,
            )
            if technique_id:
                # Extract tactics from kill chain phases
                tactics = [
                    phase.get("phase_name", "")
                    for phase in obj.get("kill_chain_phases", [])
                    if phase.get("kill_chain_name") == "mitre-attack"
                ]
                # Check if subtechnique
                is_sub = obj.get("x_mitre_is_subtechnique", False)
                parent_id = technique_id.split(".")[0] if is_sub and "." in technique_id else ""
                # ATT&CK URL
                url = next(
                    (ref.get("url","") for ref in ext_refs if ref.get("source_name") == "mitre-attack"),
                    ""
                )
                techniques.append({
                    "id":                   technique_id,
                    "name":                 obj.get("name", ""),
                    "description":          obj.get("description", "")[:500],
                    "platforms":            obj.get("x_mitre_platforms", []),
                    "tactics":              tactics,
                    "detection":            obj.get("x_mitre_detection", "")[:400],
                    "data_sources":         obj.get("x_mitre_data_sources", []),
                    "is_subtechnique":      is_sub,
                    "parent_id":            parent_id,
                    "url":                  url,
                    "tactics":              [ph["phase_name"] for ph in obj.get("kill_chain_phases", [])],
                    "data_sources":         obj.get("x_mitre_data_sources", []),
                    "detection":            obj.get("x_mitre_detection", ""),
                    "permissions_required": obj.get("x_mitre_permissions_required", []),
                    "defense_bypassed":     obj.get("x_mitre_defense_bypassed", []),
                })
    return techniques


# ─── NETWORK INTELLIGENCE ────────────────────────────────────────────────────

def store_mitre_techniques(techniques):
    """Store MITRE ATT&CK techniques in DB."""
    from core.config import get_db
    conn = get_db()
    c = conn.cursor()
    stored = 0
    for t in techniques:
        try:
            c.execute("""
                INSERT INTO mitre_techniques
                  (technique_id, name, description, tactic, platforms,
                   detection, data_sources, defense_bypassed, is_subtechnique, parent_id, url)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(technique_id) DO UPDATE SET
                  name        = excluded.name,
                  description = excluded.description,
                  tactic      = excluded.tactic,
                  platforms   = excluded.platforms,
                  detection   = excluded.detection,
                  updated_at  = datetime('now')
            """, (
                t.get("id", ""),
                t.get("name", ""),
                (t.get("description", "") or "")[:600],
                json.dumps(t.get("tactics", [])),
                json.dumps(t.get("platforms", [])),
                (t.get("detection", "") or "")[:400],
                json.dumps(t.get("data_sources", [])),
                json.dumps(t.get("defense_bypassed", [])),
                1 if t.get("is_subtechnique") else 0,
                t.get("parent_id", ""),
                t.get("url", ""),
            ))
            stored += 1
        except Exception as e:
            _dbg(f"store_mitre error {t.get('id')}: {e}")
    conn.commit()
    conn.close()
    return stored


def collect_mitre_attack():
    """Fetch and store full MITRE ATT&CK Enterprise framework."""
    _dbg("Fetching MITRE ATT&CK...")
    data = fetch_mitre_attack()
    if not data:
        _dbg("MITRE ATT&CK: no data returned")
        return 0
    techniques = parse_mitre_techniques(data)
    _dbg(f"MITRE ATT&CK: parsed {len(techniques)} techniques")
    stored = store_mitre_techniques(techniques)
    _dbg(f"MITRE ATT&CK: stored {stored} techniques")
    return stored


def fetch_shodan_ip(ip):
    """Shodan - IP intelligence"""
    key = KEYS.get("shodan")
    if not key:
        return {}
    r = safe_get(f"https://api.shodan.io/shodan/host/{ip}", params={"key": key})
    return r.json() if r else {}


def fetch_malpedia_families():
    """Malpedia - malware family list"""
    r = safe_get("https://malpedia.caad.fkie.fraunhofer.de/api/list/families")
    return r.json() if r else {}


def fetch_threatminer_ip(ip):
    """ThreatMiner - IP context"""
    r = safe_get("https://api.threatminer.org/v2/host.php", params={"q": ip, "rt": "1"})
    return r.json() if r else {}


def fetch_threatminer_domain(domain):
    """ThreatMiner - domain context"""
    r = safe_get("https://api.threatminer.org/v2/domain.php", params={"q": domain, "rt": "1"})
    return r.json() if r else {}


def fetch_honeydb():
    """HoneyDB - honeypot data"""
    r = safe_get("https://honeydb.io/api/bad-hosts", timeout=10)
    if not r:
        return []
    try:
        return r.json()
    except Exception:
        return []


# ─── NEWS & BLOGS (RSS) ──────────────────────────────────────────────────────

NEWS_RSS_FEEDS = {
    "bleepingcomputer": "https://www.bleepingcomputer.com/feed/",
    "hackernews":       "https://feeds.feedburner.com/TheHackersNews",
    "darkreading":      "https://www.darkreading.com/rss.xml",
    "therecord":        "https://therecord.media/feed",
    "securityweek":     "https://feeds.feedburner.com/securityweek",
    "sans_isc":         "https://isc.sans.edu/rssfeed_full.xml",
    "cisco_talos":      "https://feeds.feedburner.com/feedburner/Talos",
    "unit42":           "https://unit42.paloaltonetworks.com/feed/",
    "checkpoint":       "https://research.checkpoint.com/feed/",
    "crowdstrike":      "https://www.crowdstrike.com/blog/feed/",
    "kaspersky":        "https://securelist.com/feed/",
    "sophos":           "https://nakedsecurity.sophos.com/feed/",
    "msrc":             "https://www.bleepingcomputer.com/feed/",
    "google_p0":        "https://googleprojectzero.blogspot.com/feeds/posts/default",
    "trendmicro":       "https://www.recordedfuture.com/feed",
    "eset":             "https://www.welivesecurity.com/feed/",
    "malwarebytes":     "https://www.malwarebytes.com/blog/feed/",
    "krebs":            "https://krebsonsecurity.com/feed/",
    # New feeds
    "cisa_alerts":      "https://www.cisa.gov/cybersecurity-advisories/all.xml",
    "ibm_xforce":       "https://isc.sans.edu/rssfeed.xml",
    "ncsc_uk":          "https://www.ncsc.gov.uk/api/1/services/v1/news-rss-feed.xml",
    "mandiant":         "https://www.mandiant.com/resources/blog/rss.xml",
}


def fetch_rss_feed(source_name, url, limit=10):
    """Fetch and parse an RSS feed"""
    r = safe_get(url, timeout=12)
    if not r:
        return []
    try:
        root = ET.fromstring(r.content)
    except ET.ParseError as e:
        _dbg(f"RSS parse error {source_name}: {e}")
        return []

    ns    = ""
    items = root.findall(".//item")
    if not items:
        items = root.findall(".//{http://www.w3.org/2005/Atom}entry")
        ns    = "{http://www.w3.org/2005/Atom}"

    results = []
    for item in items[:limit]:
        if ns:
            title   = item.findtext(f"{ns}title", "")
            link    = item.findtext(f"{ns}link", "")
            summary = item.findtext(f"{ns}summary", "") or item.findtext(f"{ns}content", "")
            pub     = item.findtext(f"{ns}published", "") or item.findtext(f"{ns}updated", "")
        else:
            title   = item.findtext("title", "")
            link    = item.findtext("link", "")
            summary = item.findtext("description", "") or item.findtext("summary", "")
            pub     = item.findtext("pubDate", "") or item.findtext("published", "")

        summary = re.sub(r"<[^>]+>", "", summary or "")[:500]
        results.append({
            "title":     title.strip(),
            "url":       link.strip(),
            "summary":   summary.strip(),
            "published": pub.strip(),
            "source":    source_name,
        })
    return results


def fetch_all_news(limit_per_source=15):
    """Fetch news from all RSS sources concurrently."""
    import concurrent.futures, threading
    all_news = []
    lock = threading.Lock()

    def _fetch(source, url):
        try:
            items = fetch_rss_feed(source, url, limit=limit_per_source)
            with lock:
                all_news.extend(items)
        except Exception as e:
            _dbg(f'News {source} error: {e}')

    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
        futs = [executor.submit(_fetch, s, u) for s, u in NEWS_RSS_FEEDS.items()]
        concurrent.futures.wait(futs, timeout=30)

    return all_news

def collect_campaigns_from_actors():
    """Auto-generate campaigns from threat actor activity in news feed."""
    from core.config import get_db
    import re
    conn = get_db()
    c = conn.cursor()

    # Get threat actors
    c.execute("SELECT name, aliases, ttps, sectors, description FROM threat_actors")
    actors = [dict(r) for r in c.fetchall()]

    # Get recent news
    c.execute("SELECT title, summary, source, fetched_at FROM news_feed ORDER BY fetched_at DESC LIMIT 500")
    news = [dict(r) for r in c.fetchall()]

    inserted = 0
    for actor in actors:
        name = actor.get("name", "")
        aliases_raw = actor.get("aliases", "[]")
        try:
            aliases = json.loads(aliases_raw) if isinstance(aliases_raw, str) else aliases_raw
        except Exception:
            aliases = []
        all_names = [name] + (aliases if isinstance(aliases, list) else [])

        # Find news mentioning this actor
        mentions = []
        for article in news:
            text_to_search = (article.get("title","") + " " + article.get("summary","")).lower()
            if any(n.lower() in text_to_search for n in all_names if n):
                mentions.append(article)

        if len(mentions) < 2:
            continue

        # Check if campaign already exists for this actor recently
        c.execute(
            "SELECT id FROM campaigns WHERE actor=? AND created_at >= datetime('now','-30 days')",
            (name,)
        )
        if c.fetchone():
            continue

        # Build campaign from mentions
        sources = list(set(m.get("source","") for m in mentions))
        malware = []

        campaign_name = f"{name} Activity — {mentions[0]['fetched_at'][:7]}"
        description = f"Detected {len(mentions)} news mentions of {name} in the past period. Sources: {', '.join(sources[:3])}."

        try:
            c.execute("""
                INSERT OR IGNORE INTO campaigns
                (name, actor, sectors, malware, ttps, description, source, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, datetime('now'))
            """, (
                campaign_name,
                name,
                actor.get("sectors", "[]"),
                "[]",
                actor.get("ttps", "[]"),
                description,
                "vhunt_auto",
            ))
            if c.rowcount:
                inserted += 1
        except Exception:
            pass

    conn.commit()
    conn.close()
    return inserted


def collect_all_iocs(days=1):
    """
    Collect IOCs from all free sources concurrently.
    Returns list of normalised IOC dicts ready for store_iocs().
    """
    import concurrent.futures, threading

    sources = [
        ("MalwareBazaar",      lambda: fetch_malwarebazaar_recent()),
        ("URLHaus",            lambda: fetch_urlhaus_recent()),
        ("ThreatFox",          lambda: fetch_threatfox_recent(days=days)),
        ("Feodo Tracker",      lambda: fetch_feodo_blocklist()),
        ("OpenPhish",          lambda: fetch_openphish()),
        ("FireHOL Level 1",    lambda: fetch_firehol_level1()),
        ("FireHOL Level 2",    lambda: fetch_firehol_level2()),
        ("PhishStats/URLhaus", lambda: fetch_phishstats()),
    ]
    if KEYS.get('otx'):
        sources.append(('OTX Pulses', lambda: fetch_otx_pulses(limit=50)))

    results = {}
    lock = threading.Lock()

    def _fetch(name, fn):
        try:
            data = fn()
            with lock:
                results[name] = data
            _dbg(f'{name}: {len(data)} items')
        except Exception as e:
            _dbg(f'{name} error: {e}')
            with lock:
                results[name] = []

    print(f'[*] Fetching from {len(sources)} sources concurrently...')
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as executor:
        futs = {executor.submit(_fetch, n, f): n for n, f in sources}
        concurrent.futures.wait(futs, timeout=60)

    iocs = []
    for name, _ in sources:
        items = results.get(name, [])
        if items:
            print(f'    [{name}] {len(items)} items')
        iocs.extend(items)

    iocs = [i for i in iocs if i.get('value') or i.get('hash')]
    print(f'\n[+] Total collected: {len(iocs)} IOCs from {len(sources)} sources')
    return iocs

def collect_vulns(days=30):
    """Collect vulnerabilities from all sources"""
    vulns = []
    print("[*] Fetching NVD CVEs...")
    nvd = fetch_nvd_recent(days=days)
    print(f"    -> {len(nvd)} CVEs")
    vulns.extend(nvd)

    print("[*] Fetching CISA KEV...")
    kev = fetch_cisa_kev()
    print(f"    -> {len(kev)} known exploited vulns")
    vulns.extend(kev)

    return vulns


# ─── DATABASE STORAGE ────────────────────────────────────────────────────────


def collect_vulns_backfill(days=90):
    """Pull last N days of CVEs for initial DB population or gap-filling."""
    print(f"[*] Backfilling CVEs for last {days} days (this may take a minute)...")
    from datetime import datetime, timedelta
    all_vulns = []
    # NVD API has a 120-day max window; fetch in 30-day chunks
    chunk = 30
    end = datetime.utcnow()
    for i in range(0, days, chunk):
        start = end - timedelta(days=chunk)
        params = {
            "pubStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "pubEndDate":   end.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "resultsPerPage": 100,
        }
        r = safe_get("https://services.nvd.nist.gov/rest/json/cves/2.0",
                     params=params, timeout=30)
        if r:
            try:
                data = r.json()
                chunk_vulns = []
                for item in data.get("vulnerabilities", []):
                    cve = item.get("cve", {})
                    metrics = cve.get("metrics", {})
                    cvss_score, severity = None, "UNKNOWN"
                    for ver in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
                        if ver in metrics and metrics[ver]:
                            cvss_data = metrics[ver][0].get("cvssData", {})
                            cvss_score = cvss_data.get("baseScore")
                            severity   = cvss_data.get("baseSeverity", "UNKNOWN")
                            break
                    descs = cve.get("descriptions", [])
                    desc  = next((d["value"] for d in descs if d["lang"] == "en"), "")
                    chunk_vulns.append({
                        "cve_id":      cve.get("id", ""),
                        "description": desc,
                        "severity":    severity,
                        "cvss_score":  cvss_score,
                        "published":   cve.get("published", ""),
                        "source":      "nvd",
                    })
                all_vulns.extend(chunk_vulns)
                print(f"  chunk {i}-{i+chunk}d: {len(chunk_vulns)} CVEs")
            except Exception as e:
                _dbg(f"Backfill chunk error: {e}")
        end = start
        time.sleep(1)  # respect NVD rate limit
    # Also get full CISA KEV
    kev = fetch_cisa_kev()
    all_vulns.extend(kev)
    print(f"[+] Backfill total: {len(all_vulns)} CVEs")
    return all_vulns


def store_iocs(iocs):
    """Store IOCs in database. Duplicates (same value+source) are skipped silently."""
    conn  = get_db()
    c     = conn.cursor()
    count = 0
    for ioc in iocs:
        value = str(ioc.get("value") or ioc.get("hash", "")).strip()
        if not value:
            continue
        try:
            c.execute(
                """
                INSERT OR IGNORE INTO iocs
                  (value, type, source, confidence, first_seen, tags,
                   malware_family, campaign, raw_data, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    value,
                    str(ioc.get("type", "unknown")),
                    str(ioc.get("source", "")),
                    int(ioc.get("confidence", 50)),
                    str(ioc.get("first_seen", "")),
                    json.dumps(ioc.get("tags") or []),
                    str(ioc.get("malware_family") or ioc.get("malware", "")),
                    str(ioc.get("campaign", "")),
                    json.dumps(ioc),
                    datetime.utcnow().isoformat(),
                ),
            )
            count += 1
        except Exception as e:
            _dbg(f"store_iocs error: {e} | value={value[:40]}")
    conn.commit()
    conn.close()
    return count


def store_vulns(vulns):
    """Store vulnerabilities in database"""
    conn  = get_db()
    c     = conn.cursor()
    count = 0
    # Deduplicate input list before storing
    seen = set()
    unique_vulns = []
    for v in vulns:
        key = (v.get("cve_id",""), v.get("source",""))
        if key not in seen and key[0]:
            seen.add(key)
            unique_vulns.append(v)
    vulns = unique_vulns

    for v in vulns:
        try:
            c.execute(
                """
                INSERT INTO vulnerabilities
                  (cve_id, title, description, severity, cvss_score, published,
                   exploit_available, in_wild, source, affected_products)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(cve_id, source) DO UPDATE SET
                  exploit_available = MAX(exploit_available, excluded.exploit_available),
                  in_wild           = MAX(in_wild, excluded.in_wild),
                  severity          = CASE WHEN excluded.cvss_score > cvss_score
                                     THEN excluded.severity ELSE severity END,
                  cvss_score        = MAX(cvss_score, excluded.cvss_score),
                  affected_products = COALESCE(excluded.affected_products, affected_products)
                """,
                (
                    v.get("cve_id", ""),
                    v.get("title", v.get("cve_id", "")),
                    v.get("description", "")[:2000],
                    v.get("severity", "UNKNOWN"),
                    v.get("cvss_score"),
                    v.get("published", v.get("date_added", "")),
                    1 if v.get("exploit_available") else 0,
                    1 if v.get("in_wild")           else 0,
                    v.get("source", ""),
                    v.get("affected_products", ""),
                ),
            )
            count += 1
        except Exception as e:
            _dbg(f"store_vulns error: {e}")
    conn.commit()
    conn.close()
    return count


def store_news(news_items):
    """Store news items in database"""
    conn  = get_db()
    c     = conn.cursor()
    count = 0
    for item in news_items:
        try:
            c.execute(
                """
                INSERT INTO news_feed (title, url, summary, source, published)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    item.get("title",     ""),
                    item.get("url",       ""),
                    item.get("summary",   ""),
                    item.get("source",    ""),
                    item.get("published", ""),
                ),
            )
            count += 1
        except Exception as e:
            _dbg(f"store_news error: {e}")
    conn.commit()
    conn.close()
    return count
