"""V Hunt IOC Hunter - Multi-source enrichment"""
from fastapi import APIRouter, Query, HTTPException, BackgroundTasks
from pydantic import BaseModel
from typing import Optional, List
import asyncio, aiohttp, json, re, hashlib, logging
from datetime import datetime
import aiosqlite
from core.config import settings

router = APIRouter()
logger = logging.getLogger("vhunt.ioc")

# ── Type detection ─────────────────────────────────────────────────────────────
def detect_ioc_type(value: str) -> str:
    v = value.strip()
    if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', v):
        return "ip"
    if re.match(r'^[0-9a-fA-F]{32}$', v):
        return "md5"
    if re.match(r'^[0-9a-fA-F]{40}$', v):
        return "sha1"
    if re.match(r'^[0-9a-fA-F]{64}$', v):
        return "sha256"
    if re.match(r'^CVE-\d{4}-\d{4,}$', v, re.I):
        return "cve"
    if re.match(r'^https?://', v):
        return "url"
    if re.match(r'^[a-zA-Z0-9\-\.]+\.[a-zA-Z]{2,}$', v) and '.' in v:
        return "domain"
    return "unknown"

# ── ThreatFox (free, no key) ───────────────────────────────────────────────────
async def query_threatfox(value: str, ioc_type: str) -> dict:
    try:
        payload = {"query": "search_ioc", "search_term": value}
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=10)) as s:
            async with s.post("https://threatfox-api.abuse.ch/api/v1/", json=payload) as r:
                data = await r.json()
        results = data.get("data", [])
        if results and isinstance(results, list):
            r0 = results[0]
            return {
                "source": "ThreatFox",
                "verdict": "malicious",
                "confidence": r0.get("confidence_level", 75),
                "malware": r0.get("malware_printable", "Unknown"),
                "threat_type": r0.get("threat_type_desc", ""),
                "tags": r0.get("tags") or [],
                "first_seen": r0.get("first_seen", ""),
                "last_seen": r0.get("last_seen", ""),
                "reporter": r0.get("reporter", ""),
                "ioc_type": r0.get("ioc_type", ioc_type),
            }
        return {"source": "ThreatFox", "verdict": "clean", "confidence": 0}
    except Exception as e:
        logger.warning(f"ThreatFox error: {e}")
        return {"source": "ThreatFox", "verdict": "error", "error": str(e)}

# ── URLHaus (free) ─────────────────────────────────────────────────────────────
async def query_urlhaus(value: str, ioc_type: str) -> dict:
    try:
        if ioc_type == "url":
            payload = {"url": value}
            endpoint = "https://urlhaus-api.abuse.ch/v1/url/"
        elif ioc_type in ("md5", "sha256"):
            payload = {"md5_hash" if ioc_type == "md5" else "sha256_hash": value}
            endpoint = "https://urlhaus-api.abuse.ch/v1/payload/"
        elif ioc_type == "domain":
            payload = {"host": value}
            endpoint = "https://urlhaus-api.abuse.ch/v1/host/"
        else:
            return {"source": "URLHaus", "verdict": "n/a"}
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=10)) as s:
            async with s.post(endpoint, data=payload) as r:
                data = await r.json()
        if data.get("query_status") == "is_blacklisted" or data.get("query_status") == "ok":
            return {
                "source": "URLHaus",
                "verdict": "malicious",
                "confidence": 80,
                "urls_count": data.get("urls_count", 0),
                "tags": data.get("tags") or [],
            }
        return {"source": "URLHaus", "verdict": "clean", "confidence": 0}
    except Exception as e:
        logger.warning(f"URLHaus error: {e}")
        return {"source": "URLHaus", "verdict": "error", "error": str(e)}

# ── MalwareBazaar (free) ───────────────────────────────────────────────────────
async def query_malwarebazaar(value: str, ioc_type: str) -> dict:
    try:
        if ioc_type not in ("md5", "sha1", "sha256"):
            return {"source": "MalwareBazaar", "verdict": "n/a"}
        payload = {"query": "get_info", "hash": value}
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=10)) as s:
            async with s.post("https://mb-api.abuse.ch/api/v1/", data=payload) as r:
                data = await r.json()
        if data.get("query_status") == "ok":
            d = data["data"][0] if data.get("data") else {}
            return {
                "source": "MalwareBazaar",
                "verdict": "malicious",
                "confidence": 95,
                "malware_family": d.get("signature", "Unknown"),
                "file_type": d.get("file_type", ""),
                "file_size": d.get("file_size", 0),
                "tags": d.get("tags") or [],
                "first_seen": d.get("first_seen", ""),
                "reporter": d.get("reporter", ""),
            }
        return {"source": "MalwareBazaar", "verdict": "clean", "confidence": 0}
    except Exception as e:
        logger.warning(f"MalwareBazaar error: {e}")
        return {"source": "MalwareBazaar", "verdict": "error", "error": str(e)}

# ── VirusTotal ─────────────────────────────────────────────────────────────────
async def query_virustotal(value: str, ioc_type: str) -> dict:
    if not settings.VIRUSTOTAL_API_KEY:
        return {"source": "VirusTotal", "verdict": "no_key"}
    try:
        headers = {"x-apikey": settings.VIRUSTOTAL_API_KEY}
        if ioc_type == "ip":
            url = f"https://www.virustotal.com/api/v3/ip_addresses/{value}"
        elif ioc_type == "domain":
            url = f"https://www.virustotal.com/api/v3/domains/{value}"
        elif ioc_type in ("sha256", "md5", "sha1"):
            url = f"https://www.virustotal.com/api/v3/files/{value}"
        elif ioc_type == "url":
            import base64
            url_id = base64.urlsafe_b64encode(value.encode()).decode().strip("=")
            url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
        else:
            return {"source": "VirusTotal", "verdict": "n/a"}
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=15)) as s:
            async with s.get(url, headers=headers) as r:
                if r.status == 404:
                    return {"source": "VirusTotal", "verdict": "not_found", "confidence": 0}
                data = await r.json()
        stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        total = sum(stats.values()) if stats else 0
        confidence = min(int((malicious / total) * 100), 100) if total > 0 else 0
        verdict = "malicious" if malicious > 5 else ("suspicious" if suspicious > 0 or malicious > 0 else "clean")
        return {
            "source": "VirusTotal",
            "verdict": verdict,
            "confidence": confidence,
            "malicious_count": malicious,
            "suspicious_count": suspicious,
            "total_engines": total,
            "reputation": data.get("data", {}).get("attributes", {}).get("reputation", 0),
            "country": data.get("data", {}).get("attributes", {}).get("country", ""),
            "asn": data.get("data", {}).get("attributes", {}).get("asn", ""),
            "as_owner": data.get("data", {}).get("attributes", {}).get("as_owner", ""),
        }
    except Exception as e:
        logger.warning(f"VirusTotal error: {e}")
        return {"source": "VirusTotal", "verdict": "error", "error": str(e)}

# ── OTX AlienVault ────────────────────────────────────────────────────────────
async def query_otx(value: str, ioc_type: str) -> dict:
    if not settings.OTX_API_KEY:
        return {"source": "OTX AlienVault", "verdict": "no_key"}
    try:
        headers = {"X-OTX-API-KEY": settings.OTX_API_KEY}
        type_map = {"ip": "IPv4", "domain": "domain", "url": "url",
                    "md5": "file", "sha1": "file", "sha256": "file"}
        otx_type = type_map.get(ioc_type, "domain")
        url = f"https://otx.alienvault.com/api/v1/indicators/{otx_type}/{value}/general"
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=15)) as s:
            async with s.get(url, headers=headers) as r:
                if r.status != 200:
                    return {"source": "OTX AlienVault", "verdict": "not_found"}
                data = await r.json()
        pulse_count = data.get("pulse_info", {}).get("count", 0)
        verdict = "malicious" if pulse_count > 5 else ("suspicious" if pulse_count > 0 else "clean")
        return {
            "source": "OTX AlienVault",
            "verdict": verdict,
            "confidence": min(pulse_count * 10, 95),
            "pulse_count": pulse_count,
            "country": data.get("country_name", ""),
            "asn": data.get("asn", ""),
        }
    except Exception as e:
        logger.warning(f"OTX error: {e}")
        return {"source": "OTX AlienVault", "verdict": "error", "error": str(e)}

# ── Shodan ────────────────────────────────────────────────────────────────────
async def query_shodan(value: str, ioc_type: str) -> dict:
    if not settings.SHODAN_API_KEY or ioc_type != "ip":
        return {"source": "Shodan", "verdict": "n/a"}
    try:
        url = f"https://api.shodan.io/shodan/host/{value}?key={settings.SHODAN_API_KEY}"
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=15)) as s:
            async with s.get(url) as r:
                if r.status != 200:
                    return {"source": "Shodan", "verdict": "not_found"}
                data = await r.json()
        ports = data.get("ports", [])
        vulns = list(data.get("vulns", {}).keys())
        return {
            "source": "Shodan",
            "verdict": "suspicious" if vulns else "info",
            "confidence": 60 if vulns else 10,
            "ports": ports[:20],
            "open_ports_count": len(ports),
            "vulnerabilities": vulns[:10],
            "country": data.get("country_name", ""),
            "org": data.get("org", ""),
            "isp": data.get("isp", ""),
            "hostnames": data.get("hostnames", [])[:5],
            "os": data.get("os", ""),
            "last_update": data.get("last_update", ""),
        }
    except Exception as e:
        logger.warning(f"Shodan error: {e}")
        return {"source": "Shodan", "verdict": "error", "error": str(e)}

# ── GreyNoise ─────────────────────────────────────────────────────────────────
async def query_greynoise(value: str, ioc_type: str) -> dict:
    if not settings.GREYNOISE_API_KEY or ioc_type != "ip":
        return {"source": "GreyNoise", "verdict": "n/a"}
    try:
        headers = {"key": settings.GREYNOISE_API_KEY}
        url = f"https://api.greynoise.io/v3/community/{value}"
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=10)) as s:
            async with s.get(url, headers=headers) as r:
                if r.status == 404:
                    return {"source": "GreyNoise", "verdict": "not_seen"}
                data = await r.json()
        noise = data.get("noise", False)
        riot = data.get("riot", False)
        classification = data.get("classification", "unknown")
        verdict = "benign" if riot else ("malicious" if classification == "malicious" else ("suspicious" if noise else "clean"))
        return {
            "source": "GreyNoise",
            "verdict": verdict,
            "confidence": 80 if classification == "malicious" else 20,
            "noise": noise,
            "riot": riot,
            "classification": classification,
            "name": data.get("name", ""),
            "link": data.get("link", ""),
        }
    except Exception as e:
        logger.warning(f"GreyNoise error: {e}")
        return {"source": "GreyNoise", "verdict": "error", "error": str(e)}

# ── NVD CVE ───────────────────────────────────────────────────────────────────
async def query_nvd(value: str, ioc_type: str) -> dict:
    if ioc_type != "cve":
        return {"source": "NVD", "verdict": "n/a"}
    try:
        url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={value.upper()}"
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=15)) as s:
            async with s.get(url) as r:
                data = await r.json()
        vulns = data.get("vulnerabilities", [])
        if not vulns:
            return {"source": "NVD", "verdict": "not_found"}
        cve = vulns[0].get("cve", {})
        metrics = cve.get("metrics", {})
        cvss_v3 = metrics.get("cvssMetricV31", metrics.get("cvssMetricV30", []))
        score = 0.0
        vector = ""
        if cvss_v3:
            cvss_data = cvss_v3[0].get("cvssData", {})
            score = cvss_data.get("baseScore", 0.0)
            vector = cvss_data.get("vectorString", "")
        descriptions = cve.get("descriptions", [])
        desc = next((d["value"] for d in descriptions if d.get("lang") == "en"), "")
        severity = "CRITICAL" if score >= 9 else ("HIGH" if score >= 7 else ("MEDIUM" if score >= 4 else "LOW"))
        return {
            "source": "NVD",
            "verdict": "vulnerability",
            "confidence": int(score * 10),
            "cvss_score": score,
            "cvss_vector": vector,
            "severity": severity,
            "description": desc[:500],
            "published": cve.get("published", ""),
            "last_modified": cve.get("lastModified", ""),
        }
    except Exception as e:
        logger.warning(f"NVD error: {e}")
        return {"source": "NVD", "verdict": "error", "error": str(e)}

# ── Main enrichment ───────────────────────────────────────────────────────────
async def enrich_ioc(value: str, ioc_type: str) -> dict:
    """Run all source queries in parallel"""
    tasks = [
        query_threatfox(value, ioc_type),
        query_urlhaus(value, ioc_type),
        query_malwarebazaar(value, ioc_type),
        query_virustotal(value, ioc_type),
        query_otx(value, ioc_type),
        query_shodan(value, ioc_type),
        query_greynoise(value, ioc_type),
        query_nvd(value, ioc_type),
    ]
    results = await asyncio.gather(*tasks, return_exceptions=True)
    source_results = [r for r in results if isinstance(r, dict)]

    # Determine overall verdict
    malicious_count = sum(1 for r in source_results if r.get("verdict") == "malicious")
    suspicious_count = sum(1 for r in source_results if r.get("verdict") in ("suspicious", "vulnerability"))
    max_conf = max((r.get("confidence", 0) for r in source_results), default=0)

    if malicious_count >= 2 or max_conf >= 80:
        overall_verdict = "MALICIOUS"
        severity = "CRITICAL" if max_conf >= 90 else "HIGH"
    elif malicious_count == 1 or suspicious_count >= 2:
        overall_verdict = "SUSPICIOUS"
        severity = "HIGH"
    elif suspicious_count == 1:
        overall_verdict = "SUSPICIOUS"
        severity = "MEDIUM"
    else:
        overall_verdict = "CLEAN"
        severity = "LOW"

    # Extract aggregated metadata
    country = next((r.get("country", "") for r in source_results if r.get("country")), "")
    asn = next((r.get("asn", "") for r in source_results if r.get("asn")), "")
    all_tags = []
    for r in source_results:
        if isinstance(r.get("tags"), list):
            all_tags.extend(r["tags"])

    return {
        "value": value,
        "type": ioc_type,
        "verdict": overall_verdict,
        "severity": severity,
        "confidence": max_conf,
        "country": country,
        "asn": asn,
        "tags": list(set(all_tags))[:15],
        "sources": source_results,
        "malicious_sources": malicious_count,
        "queried_at": datetime.utcnow().isoformat()
    }

# ── Routes ─────────────────────────────────────────────────────────────────────
@router.get("/search")
async def search_ioc(q: str = Query(..., min_length=2), type: str = Query("auto")):
    value = q.strip()
    ioc_type = type if type != "auto" else detect_ioc_type(value)
    result = await enrich_ioc(value, ioc_type)

    # Cache in DB
    try:
        async with aiosqlite.connect(settings.DB_PATH) as db:
            await db.execute("""
                INSERT OR REPLACE INTO iocs
                (value, type, verdict, severity, confidence, country, asn, tags, sources, last_seen, created_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,?)
            """, (
                value, ioc_type, result["verdict"], result["severity"],
                result["confidence"], result.get("country",""), result.get("asn",""),
                json.dumps(result.get("tags",[])), json.dumps(result["sources"]),
                datetime.utcnow(), datetime.utcnow()
            ))
            await db.commit()
    except Exception as e:
        logger.warning(f"DB cache error: {e}")

    return result

@router.post("/bulk")
async def bulk_ioc(body: dict):
    iocs_raw = body.get("iocs", [])
    if len(iocs_raw) > 100:
        raise HTTPException(400, "Max 100 IOCs per bulk request")
    results = []
    for val in iocs_raw:
        ioc_type = detect_ioc_type(val.strip())
        result = await enrich_ioc(val.strip(), ioc_type)
        results.append(result)
    return {"count": len(results), "results": results}

@router.get("/recent")
async def recent_iocs(limit: int = 50, severity: Optional[str] = None):
    async with aiosqlite.connect(settings.DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        if severity:
            cur = await db.execute("SELECT * FROM iocs WHERE severity=? ORDER BY created_at DESC LIMIT ?",
                                   (severity.upper(), limit))
        else:
            cur = await db.execute("SELECT * FROM iocs ORDER BY created_at DESC LIMIT ?", (limit,))
        rows = await cur.fetchall()
    return [dict(r) for r in rows]

@router.get("/stats")
async def ioc_stats():
    async with aiosqlite.connect(settings.DB_PATH) as db:
        async with db.execute("SELECT type, COUNT(*) as cnt FROM iocs GROUP BY type") as cur:
            by_type = {r[0]: r[1] for r in await cur.fetchall()}
        async with db.execute("SELECT severity, COUNT(*) as cnt FROM iocs GROUP BY severity") as cur:
            by_sev = {r[0]: r[1] for r in await cur.fetchall()}
        async with db.execute("SELECT COUNT(*) FROM iocs") as cur:
            total = (await cur.fetchone())[0]
    return {"total": total, "by_type": by_type, "by_severity": by_sev}
