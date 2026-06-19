"""
V Hunt — TAXII 2.1 Server Module
Pure Flask implementation, OASIS TAXII 2.1 compliant.
Compatible with OpenCTI, MISP, Cortex XSOAR, any TAXII 2.1 client.
"""
import json, uuid, sqlite3, re
from datetime import datetime, timezone
from typing import Optional

DB_PATH = "/opt/vhunt/data/vhunt.db"

TAXII_CONTENT_TYPE = "application/taxii+json;version=2.1"
STIX_CONTENT_TYPE  = "application/stix+json;version=2.1"

COLLECTIONS = {
    "iocs": {
        "id": "iocs-collection-vhunt-001",
        "title": "V Hunt IOC Feed",
        "description": "Indicators of Compromise - IPs, domains, URLs, hashes",
        "can_read": True, "can_write": True,
        "media_types": [STIX_CONTENT_TYPE],
    },
    "threat-actors": {
        "id": "actors-collection-vhunt-002",
        "title": "V Hunt Threat Actors",
        "description": "Known threat actor profiles with TTPs and motivations",
        "can_read": True, "can_write": False,
        "media_types": [STIX_CONTENT_TYPE],
    },
    "vulnerabilities": {
        "id": "vulns-collection-vhunt-003",
        "title": "V Hunt CVE Intelligence",
        "description": "CVEs with CVSS v4, EPSS, exploit status",
        "can_read": True, "can_write": False,
        "media_types": [STIX_CONTENT_TYPE],
    },
    "campaigns": {
        "id": "campaigns-collection-vhunt-004",
        "title": "V Hunt Campaigns",
        "description": "Tracked threat campaigns with IOCs and TTPs",
        "can_read": True, "can_write": False,
        "media_types": [STIX_CONTENT_TYPE],
    },
}

COLLECTION_BY_ID = {v["id"]: k for k, v in COLLECTIONS.items()}

def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")

def _sid(t):
    return f"{t}--{uuid.uuid4()}"

def get_db():
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    return db

IOC_PATTERN_MAP = {
    "ip":     lambda v: f"[ipv4-addr:value = '{v}']",
    "ipv4":   lambda v: f"[ipv4-addr:value = '{v}']",
    "ipv6":   lambda v: f"[ipv6-addr:value = '{v}']",
    "domain": lambda v: f"[domain-name:value = '{v}']",
    "url":    lambda v: f"[url:value = '{v}']",
    "md5":    lambda v: f"[file:hashes.MD5 = '{v}']",
    "sha256": lambda v: f"[file:hashes.SHA-256 = '{v}']",
    "sha1":   lambda v: f"[file:hashes.SHA-1 = '{v}']",
    "email":  lambda v: f"[email-addr:value = '{v}']",
    "cve":    lambda v: f"[vulnerability:name = '{v}']",
}

def ioc_to_stix(ioc):
    itype = (ioc.get("type") or "").lower()
    val   = ioc.get("value", "")
    if not val or itype not in IOC_PATTERN_MAP:
        return None
    return {
        "type": "indicator", "spec_version": "2.1",
        "id": _sid("indicator"),
        "created": ioc.get("first_seen") or _now(),
        "modified": _now(),
        "name": f"{itype.upper()}: {val}",
        "description": f"Source: {ioc.get('source','')} | Actor: {ioc.get('threat_actor','')}",
        "pattern": IOC_PATTERN_MAP[itype](val),
        "pattern_type": "stix",
        "valid_from": ioc.get("first_seen") or _now(),
        "confidence": min(100, max(0, int(ioc.get("confidence") or 50))),
        "labels": ["malicious-activity"],
    }

def actor_to_stix(actor):
    def sl(v):
        if not v: return []
        if isinstance(v, list): return v
        try: return json.loads(v)
        except: return [s.strip() for s in str(v).split(",") if s.strip()]
    return {
        "type": "threat-actor", "spec_version": "2.1",
        "id": _sid("threat-actor"), "created": _now(), "modified": _now(),
        "name": actor.get("name", "Unknown"),
        "description": f"Origin: {actor.get('origin','')} | Motivation: {actor.get('motivation','')}",
        "aliases": sl(actor.get("aliases")),
        "threat_actor_types": ["nation-state"],
        "primary_motivation": actor.get("motivation", "unknown"),
        "labels": ["threat-actor"],
    }

def cve_to_stix(cve):
    return {
        "type": "vulnerability", "spec_version": "2.1",
        "id": _sid("vulnerability"),
        "created": cve.get("published") or _now(), "modified": _now(),
        "name": cve.get("cve_id", "Unknown"),
        "description": (cve.get("description") or "")[:1000],
        "labels": ["vulnerability"],
        "external_references": [{
            "source_name": "cve",
            "url": f"https://nvd.nist.gov/vuln/detail/{cve.get('cve_id','')}",
            "external_id": cve.get("cve_id", ""),
        }],
    }

def campaign_to_stix(camp):
    return {
        "type": "campaign", "spec_version": "2.1",
        "id": _sid("campaign"), "created": _now(), "modified": _now(),
        "name": camp.get("name", "Unknown"),
        "description": f"Actor: {camp.get('actor','')} | Malware: {camp.get('malware','')}",
        "labels": ["campaign"],
    }

def get_collection_objects(key, added_after=None, limit=100, offset=0):
    db = get_db()
    objects = []
    try:
        if key == "iocs":
            q = "SELECT * FROM iocs WHERE is_stale=0"
            params = []
            if added_after:
                q += " AND first_seen > ?"
                params.append(added_after)
            q += " ORDER BY first_seen DESC LIMIT ? OFFSET ?"
            params += [limit, offset]
            rows = db.execute(q, params).fetchall()
            objects = [o for o in (ioc_to_stix(dict(r)) for r in rows) if o]
        elif key == "threat-actors":
            rows = db.execute("SELECT * FROM threat_actors LIMIT ? OFFSET ?", (limit, offset)).fetchall()
            objects = [actor_to_stix(dict(r)) for r in rows]
        elif key == "vulnerabilities":
            rows = db.execute("SELECT * FROM vulnerabilities ORDER BY cvss_score DESC LIMIT ? OFFSET ?", (limit, offset)).fetchall()
            objects = [cve_to_stix(dict(r)) for r in rows]
        elif key == "campaigns":
            rows = db.execute("SELECT * FROM campaigns LIMIT ? OFFSET ?", (limit, offset)).fetchall()
            objects = [campaign_to_stix(dict(r)) for r in rows]
    except Exception as e:
        print(f"TAXII fetch error: {e}")
    finally:
        db.close()
    return objects, len(objects)

def store_objects(key, objects):
    if key != "iocs":
        return {"status": "failure", "failure_count": len(objects), "success_count": 0,
                "total_count": len(objects), "pending_count": 0, "successes": [], "failures": [{"message": "Read-only collection"}]}
    db = get_db()
    ok, fail = [], []
    for obj in objects:
        try:
            pat = obj.get("pattern", "")
            m = re.search(r"= '([^']+)'", pat)
            if not m:
                fail.append({"id": obj.get("id","?"), "message": "Cannot parse pattern"})
                continue
            val = m.group(1)
            if "ipv4-addr" in pat: t = "ip"
            elif "domain-name" in pat: t = "domain"
            elif "url:value" in pat: t = "url"
            elif "SHA-256" in pat: t = "sha256"
            elif "MD5" in pat: t = "md5"
            else: t = "unknown"
            db.execute("INSERT OR IGNORE INTO iocs (value,type,source,confidence,decay_score,is_stale) VALUES (?,?,'taxii-ingest',?,100,0)",
                       (val, t, obj.get("confidence", 50)))
            ok.append({"id": obj.get("id","?")})
        except Exception as e:
            fail.append({"id": obj.get("id","?"), "message": str(e)})
    db.commit()
    db.close()
    return {
        "id": str(uuid.uuid4()), "status": "complete",
        "request_timestamp": _now(),
        "total_count": len(objects), "success_count": len(ok),
        "failure_count": len(fail), "pending_count": 0,
        "successes": ok, "failures": fail,
    }

def get_taxii_stats():
    db = get_db()
    s = {}
    try:
        s["iocs"]            = db.execute("SELECT COUNT(*) FROM iocs WHERE is_stale=0").fetchone()[0]
        s["threat_actors"]   = db.execute("SELECT COUNT(*) FROM threat_actors").fetchone()[0]
        s["vulnerabilities"] = db.execute("SELECT COUNT(*) FROM vulnerabilities").fetchone()[0]
        s["campaigns"]       = db.execute("SELECT COUNT(*) FROM campaigns").fetchone()[0]
    except: pass
    db.close()
    s["collections"] = len(COLLECTIONS)
    s["spec_version"] = "2.1"
    return s
