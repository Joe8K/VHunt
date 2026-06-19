"""
V Hunt — STIX 2.1 Export Module
Converts IOCs, Threat Actors, CVEs, and Campaigns into STIX 2.1 bundles
compatible with MISP, OpenCTI, and any TAXII-capable platform.
"""
import json
import uuid
import re
from datetime import datetime, timezone
from typing import Dict, List, Optional

# ── helpers ──────────────────────────────────────────────────────────────────

def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")

def _sid(type_: str) -> str:
    return f"{type_}--{uuid.uuid4()}"

def _clean(val):
    if val is None:
        return []
    if isinstance(val, list):
        return val
    try:
        parsed = json.loads(val)
        if isinstance(parsed, list):
            return parsed
        return [str(parsed)]
    except Exception:
        return [s.strip() for s in str(val).split(",") if s.strip()]

# ── IOC → STIX indicator ─────────────────────────────────────────────────────

IOC_PATTERN_MAP = {
    "ip":        lambda v: f"[ipv4-addr:value = '{v}']",
    "ipv4":      lambda v: f"[ipv4-addr:value = '{v}']",
    "ipv6":      lambda v: f"[ipv6-addr:value = '{v}']",
    "domain":    lambda v: f"[domain-name:value = '{v}']",
    "url":       lambda v: f"[url:value = '{v}']",
    "md5":       lambda v: f"[file:hashes.MD5 = '{v}']",
    "sha1":      lambda v: f"[file:hashes.SHA-1 = '{v}']",
    "sha256":    lambda v: f"[file:hashes.SHA-256 = '{v}']",
    "hash":      lambda v: f"[file:hashes.MD5 = '{v}']",
    "email":     lambda v: f"[email-addr:value = '{v}']",
    "cve":       lambda v: f"[vulnerability:name = '{v}']",
}

def ioc_to_indicator(ioc: dict) -> Optional[dict]:
    ioc_type = (ioc.get("type") or "").lower()
    value    = ioc.get("value", "")
    if not value:
        return None

    pattern_fn = IOC_PATTERN_MAP.get(ioc_type)
    if not pattern_fn:
        # fallback: treat as domain
        pattern_fn = lambda v: f"[domain-name:value = '{v}']"

    tags      = _clean(ioc.get("tags"))
    ttps      = _clean(ioc.get("mitre_techniques"))
    conf      = int(ioc.get("confidence") or 50)
    stix_conf = "high" if conf >= 75 else "medium" if conf >= 40 else "low"

    obj = {
        "type": "indicator",
        "spec_version": "2.1",
        "id": _sid("indicator"),
        "created": ioc.get("first_seen") or _now(),
        "modified": ioc.get("last_seen") or _now(),
        "name": f"{ioc_type.upper()} - {value}",
        "description": f"IOC collected by V Hunt from {ioc.get('source','unknown')}",
        "pattern": pattern_fn(value),
        "pattern_type": "stix",
        "valid_from": ioc.get("first_seen") or _now(),
        "confidence": conf,
        "indicator_types": ["malicious-activity"],
        "labels": tags[:10] if tags else [],
        "external_references": [],
        "extensions": {
            "x-vhunt-ioc": {
                "source": ioc.get("source"),
                "threat_actor": ioc.get("threat_actor"),
                "campaign": ioc.get("campaign"),
                "malware_family": ioc.get("malware_family"),
                "decay_score": ioc.get("decay_score"),
                "mitre_techniques": ttps,
            }
        }
    }

    # attach kill-chain phases from MITRE TTPs
    if ttps:
        obj["kill_chain_phases"] = [
            {"kill_chain_name": "mitre-attack", "phase_name": t.lower().replace(".", "-")}
            for t in ttps[:5]
        ]

    return obj

# ── Threat Actor → STIX threat-actor ─────────────────────────────────────────

def actor_to_stix(actor: dict) -> dict:
    aliases   = _clean(actor.get("aliases"))
    sectors   = _clean(actor.get("sectors"))
    ttps      = _clean(actor.get("ttps"))
    motivation = actor.get("motivation") or "unknown"

    mot_map = {
        "financial": "financial-gain",
        "espionage": "espionage",
        "hacktivism": "ideology",
        "disruption": "organizational-gain",
        "unknown": "unknown",
    }
    stix_mot = mot_map.get(motivation.lower(), "unknown")

    obj = {
        "type": "threat-actor",
        "spec_version": "2.1",
        "id": _sid("threat-actor"),
        "created": actor.get("first_seen") or _now(),
        "modified": actor.get("last_seen") or _now(),
        "name": actor.get("name", "Unknown"),
        "description": actor.get("description") or "",
        "threat_actor_types": ["crime-syndicate"],
        "aliases": aliases,
        "first_seen": actor.get("first_seen") or _now(),
        "goals": sectors[:5] if sectors else [],
        "sophistication": "advanced",
        "resource_level": "government" if stix_mot == "espionage" else "organization",
        "primary_motivation": stix_mot,
        "labels": ttps[:10] if ttps else [],
        "external_references": [
            {"source_name": "V Hunt", "description": f"Origin: {actor.get('origin','unknown')}"}
        ],
    }
    return obj

# ── CVE → STIX vulnerability ──────────────────────────────────────────────────

def cve_to_stix(cve: dict) -> dict:
    refs = [{"source_name": "cve", "external_id": cve.get("cve_id", ""), "url": f"https://nvd.nist.gov/vuln/detail/{cve.get('cve_id','')}"}]
    obj = {
        "type": "vulnerability",
        "spec_version": "2.1",
        "id": _sid("vulnerability"),
        "created": cve.get("published") or _now(),
        "modified": cve.get("created_at") or _now(),
        "name": cve.get("cve_id", "Unknown CVE"),
        "description": cve.get("description") or cve.get("title") or "",
        "labels": [cve.get("severity", "unknown").lower()],
        "external_references": refs,
        "extensions": {
            "x-vhunt-cve": {
                "cvss_score": cve.get("cvss_score"),
                "exploit_available": bool(cve.get("exploit_available")),
                "patch_available": bool(cve.get("patch_available")),
                "in_wild": bool(cve.get("in_wild")),
                "affected_products": _clean(cve.get("affected_products")),
                "source": cve.get("source"),
            }
        }
    }
    return obj

# ── Campaign → STIX campaign ──────────────────────────────────────────────────

def campaign_to_stix(camp: dict) -> dict:
    obj = {
        "type": "campaign",
        "spec_version": "2.1",
        "id": _sid("campaign"),
        "created": camp.get("start_date") or _now(),
        "modified": camp.get("created_at") or _now(),
        "name": camp.get("name", "Unknown Campaign"),
        "description": camp.get("description") or "",
        "first_seen": camp.get("start_date") or _now(),
        "last_seen": camp.get("end_date") or _now(),
        "labels": _clean(camp.get("malware"))[:5],
        "external_references": [],
        "extensions": {
            "x-vhunt-campaign": {
                "actor": camp.get("actor"),
                "sectors": _clean(camp.get("sectors")),
                "regions": _clean(camp.get("regions")),
                "ttps": _clean(camp.get("ttps")),
            }
        }
    }
    return obj

# ── Bundle builder ────────────────────────────────────────────────────────────

def _make_identity() -> dict:
    return {
        "type": "identity",
        "spec_version": "2.1",
        "id": "identity--vhunt-platform",
        "created": "2026-01-01T00:00:00.000Z",
        "modified": "2026-01-01T00:00:00.000Z",
        "name": "V Hunt CTI Platform",
        "identity_class": "system",
        "description": "Cyber Threat Intelligence Fusion & Prediction Platform",
    }

def build_bundle(objects: List[dict]) -> dict:
    return {
        "type": "bundle",
        "id": _sid("bundle"),
        "spec_version": "2.1",
        "created": _now(),
        "objects": [_make_identity()] + [o for o in objects if o],
    }

# ── Main export function ──────────────────────────────────────────────────────

def export_stix(
    include_iocs: bool = True,
    include_actors: bool = True,
    include_cves: bool = False,
    include_campaigns: bool = True,
    ioc_type_filter: str = "",
    actor_filter: str = "",
    limit: int = 500,
    db_path: str = "/opt/vhunt/data/vhunt.db"
) -> dict:
    import sqlite3
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    objects = []
    stats = {"iocs": 0, "actors": 0, "cves": 0, "campaigns": 0}

    if include_iocs:
        q = "SELECT * FROM iocs WHERE is_stale = 0"
        params = []
        if ioc_type_filter:
            q += " AND type = ?"
            params.append(ioc_type_filter)
        if actor_filter:
            q += " AND threat_actor LIKE ?"
            params.append(f"%{actor_filter}%")
        q += f" ORDER BY created_at DESC LIMIT {limit}"
        rows = cur.execute(q, params).fetchall()
        for row in rows:
            obj = ioc_to_indicator(dict(row))
            if obj:
                objects.append(obj)
                stats["iocs"] += 1

    if include_actors:
        q = "SELECT * FROM threat_actors ORDER BY name"
        if actor_filter:
            q = "SELECT * FROM threat_actors WHERE name LIKE ? ORDER BY name"
            rows = cur.execute(q, (f"%{actor_filter}%",)).fetchall()
        else:
            rows = cur.execute(q).fetchall()
        for row in rows:
            objects.append(actor_to_stix(dict(row)))
            stats["actors"] += 1

    if include_cves:
        rows = cur.execute(
            "SELECT * FROM vulnerabilities ORDER BY created_at DESC LIMIT 200"
        ).fetchall()
        for row in rows:
            objects.append(cve_to_stix(dict(row)))
            stats["cves"] += 1

    if include_campaigns:
        rows = cur.execute(
            "SELECT * FROM campaigns ORDER BY start_date DESC LIMIT 100"
        ).fetchall()
        for row in rows:
            objects.append(campaign_to_stix(dict(row)))
            stats["campaigns"] += 1

    conn.close()
    bundle = build_bundle(objects)
    bundle["_meta"] = {
        "exported_at": _now(),
        "total_objects": len(objects),
        "stats": stats,
        "generated_by": "V Hunt v1.5.0",
    }
    return bundle
