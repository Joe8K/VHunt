"""
V Hunt — Campaign Auto-Clustering Engine
Groups IOCs into campaigns using similarity analysis:
- Same malware family + overlapping timeframe
- Same C2 infrastructure
- Same source + tag patterns
- AI-powered campaign naming and profiling
"""
import json
from datetime import datetime, timedelta
from typing import Dict, List
from core.config import get_db, init_db


CLUSTER_STRATEGIES = [
    "malware_family",   # Group by malware family + timeframe
    "c2_infrastructure", # Group by shared C2 IPs
    "tag_similarity",   # Group by shared tags/TTPs
]


def cluster_by_malware_family(days: int = 30, min_iocs: int = 5) -> List[Dict]:
    """Cluster IOCs by malware family within a timeframe."""
    init_db()
    conn = get_db()
    c = conn.cursor()

    c.execute("""
        SELECT
            malware_family,
            COUNT(*) as ioc_count,
            COUNT(DISTINCT source) as source_count,
            COUNT(DISTINCT type) as type_count,
            MIN(created_at) as first_seen,
            MAX(created_at) as last_seen,
            GROUP_CONCAT(DISTINCT source) as sources,
            GROUP_CONCAT(DISTINCT type) as types
        FROM iocs
        WHERE malware_family != '' AND malware_family IS NOT NULL
        AND malware_family NOT IN ('Unknown malware', 'Unknown', '')
        AND created_at >= datetime('now', ?)
        GROUP BY malware_family
        HAVING ioc_count >= ?
        ORDER BY ioc_count DESC
    """, (f"-{days} days", min_iocs))
    families = [dict(r) for r in c.fetchall()]

    clusters = []
    for fam in families:
        # Get sample IOCs
        c.execute("""
            SELECT value, type, source, confidence, tags
            FROM iocs
            WHERE malware_family=? AND created_at >= datetime('now', ?)
            ORDER BY confidence DESC LIMIT 10
        """, (fam["malware_family"], f"-{days} days"))
        sample_iocs = [dict(r) for r in c.fetchall()]

        # Get C2 IPs if any
        c.execute("""
            SELECT value FROM iocs
            WHERE malware_family=? AND type IN ('ip','ipv4')
            AND created_at >= datetime('now', ?)
            LIMIT 5
        """, (fam["malware_family"], f"-{days} days"))
        c2_ips = [r["value"] for r in c.fetchall()]

        clusters.append({
            "cluster_id": f"CLU-{fam['malware_family'].replace(' ','_').upper()[:20]}",
            "name": f"{fam['malware_family']} Campaign",
            "strategy": "malware_family",
            "malware_family": fam["malware_family"],
            "ioc_count": fam["ioc_count"],
            "source_count": fam["source_count"],
            "type_count": fam["type_count"],
            "first_seen": fam["first_seen"],
            "last_seen": fam["last_seen"],
            "sources": fam["sources"].split(",") if fam["sources"] else [],
            "ioc_types": fam["types"].split(",") if fam["types"] else [],
            "c2_ips": c2_ips,
            "sample_iocs": sample_iocs,
            "confidence": min(95, 50 + fam["ioc_count"] // 10),
        })

    conn.close()
    return clusters


def cluster_by_c2(days: int = 30, min_iocs: int = 3) -> List[Dict]:
    """Cluster IOCs sharing C2 infrastructure."""
    init_db()
    conn = get_db()
    c = conn.cursor()

    # Find IPs that appear alongside multiple malware families
    c.execute("""
        SELECT
            value as c2_ip,
            COUNT(DISTINCT malware_family) as family_count,
            GROUP_CONCAT(DISTINCT malware_family) as families,
            COUNT(*) as related_iocs,
            source,
            MIN(created_at) as first_seen,
            MAX(created_at) as last_seen
        FROM iocs
        WHERE type IN ('ip','ipv4') AND value != ''
        AND created_at >= datetime('now', ?)
        GROUP BY value
        HAVING family_count >= 2 OR related_iocs >= ?
        ORDER BY related_iocs DESC
        LIMIT 20
    """, (f"-{days} days", min_iocs))
    c2_clusters = [dict(r) for r in c.fetchall()]

    clusters = []
    for c2 in c2_clusters:
        families = [f for f in (c2["families"] or "").split(",") if f]
        clusters.append({
            "cluster_id": f"C2-{c2['c2_ip'].replace('.','_')}",
            "name": f"Shared C2 Infrastructure: {c2['c2_ip']}",
            "strategy": "c2_infrastructure",
            "c2_ip": c2["c2_ip"],
            "malware_families": families,
            "ioc_count": c2["related_iocs"],
            "source_count": 1,
            "first_seen": c2["first_seen"],
            "last_seen": c2["last_seen"],
            "sources": [c2["source"]],
            "confidence": min(90, 40 + len(families) * 15),
        })

    conn.close()
    return clusters


def ai_profile_cluster(cluster: Dict) -> Dict:
    """Use AI to generate campaign profile and threat assessment."""
    from modules.ai_provider import call_ai
    from modules.ai_engine import _extract_json

    sample = json.dumps({
        "malware_family": cluster.get("malware_family", ""),
        "ioc_count": cluster.get("ioc_count", 0),
        "sources": cluster.get("sources", []),
        "ioc_types": cluster.get("ioc_types", []),
        "c2_ips": cluster.get("c2_ips", [])[:3],
        "first_seen": cluster.get("first_seen", ""),
        "last_seen": cluster.get("last_seen", ""),
    }, indent=2)

    prompt = f"""You are a CTI analyst. Profile this threat cluster and generate a campaign assessment.

Cluster Data:
{sample}

Return JSON:
{{
  "campaign_name": "Descriptive campaign name",
  "threat_actor": "Likely threat actor or 'Unknown'",
  "campaign_type": "Ransomware|Stealer|RAT|Botnet|APT|Phishing|etc",
  "severity": "CRITICAL|HIGH|MEDIUM|LOW",
  "summary": "2-3 sentence campaign description",
  "tactics": ["tactic1", "tactic2"],
  "target_sectors": ["sector1", "sector2"],
  "target_regions": ["region1", "region2"],
  "mitre_techniques": ["T1xxx", "T1xxx"],
  "recommendations": ["rec1", "rec2", "rec3"],
  "attribution_confidence": 0-100
}}
Return ONLY valid JSON."""

    try:
        raw = call_ai(prompt, max_tokens=1000, task="correlate")
        return _extract_json(raw)
    except Exception as e:
        return {"error": str(e)}


def store_clusters(clusters: List[Dict], ai_profile: bool = False) -> int:
    """Store discovered clusters as campaigns in DB."""
    init_db()
    conn = get_db()
    c = conn.cursor()
    stored = 0

    for cluster in clusters:
        # Check if campaign already exists
        c.execute(
            "SELECT id FROM campaigns WHERE name=? AND created_at >= datetime('now','-7 days')",
            (cluster["name"],)
        )
        if c.fetchone():
            continue

        profile = {}
        if ai_profile and cluster.get("ioc_count", 0) >= 5:
            profile = ai_profile_cluster(cluster)

        name = profile.get("campaign_name") or cluster["name"]
        actor = profile.get("threat_actor", "")
        sectors = json.dumps(profile.get("target_sectors") or [])
        regions = json.dumps(profile.get("target_regions") or [])
        malware = json.dumps([cluster.get("malware_family","")]
                             if cluster.get("malware_family") else
                             cluster.get("malware_families", []))
        ttps = json.dumps(profile.get("mitre_techniques") or [])
        description = profile.get("summary") or f"Auto-clustered campaign with {cluster['ioc_count']} IOCs from {', '.join(cluster.get('sources',[])[:3])}"

        try:
            c.execute("""
                INSERT OR IGNORE INTO campaigns
                (name, actor, sectors, regions, malware, ttps, description, source, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, datetime('now'))
            """, (name, actor, sectors, regions, malware, ttps, description, "vhunt_cluster"))
            if c.rowcount:
                stored += 1
        except Exception as e:
            print(f"Store cluster error: {e}")

    conn.commit()
    conn.close()
    return stored


def run_full_clustering(days: int = 30, min_iocs: int = 5,
                        ai_profile: bool = False) -> Dict:
    """Run all clustering strategies and store results."""
    print("[*] Clustering by malware family...")
    family_clusters = cluster_by_malware_family(days=days, min_iocs=min_iocs)

    print("[*] Clustering by C2 infrastructure...")
    c2_clusters = cluster_by_c2(days=days, min_iocs=3)

    all_clusters = family_clusters + c2_clusters
    print(f"[*] Found {len(all_clusters)} clusters ({len(family_clusters)} family, {len(c2_clusters)} C2)")

    print("[*] Storing campaigns...")
    stored = store_clusters(all_clusters, ai_profile=ai_profile)

    return {
        "total_clusters": len(all_clusters),
        "family_clusters": len(family_clusters),
        "c2_clusters": len(c2_clusters),
        "stored": stored,
        "clusters": all_clusters[:20],
    }


def get_campaign_stats() -> Dict:
    """Get campaign statistics for dashboard."""
    init_db()
    conn = get_db()
    c = conn.cursor()

    c.execute("SELECT COUNT(*) FROM campaigns")
    total = c.fetchone()[0]

    c.execute("""
        SELECT name, actor, source, created_at, malware
        FROM campaigns ORDER BY created_at DESC LIMIT 10
    """)
    recent = [dict(r) for r in c.fetchall()]

    c.execute("""
        SELECT source, COUNT(*) as cnt
        FROM campaigns GROUP BY source ORDER BY cnt DESC
    """)
    by_source = [dict(r) for r in c.fetchall()]

    conn.close()
    return {"total": total, "recent": recent, "by_source": by_source}
