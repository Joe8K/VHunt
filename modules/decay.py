"""
V Hunt — IOC Decay Scoring Engine
Automatically scores IOC freshness and marks stale indicators.
No free tool does this automatically.
"""
import math
from datetime import datetime, timezone
from typing import Dict, List, Tuple
from core.config import get_db, init_db

# Decay half-life in days per IOC type
# After half-life days, score drops to 50. After 2x, drops to 25.
DECAY_HALFLIFE = {
    "ip":           7,
    "ipv4":         7,
    "ipv6":         7,
    "c2_ip":        5,
    "domain":       14,
    "url":          10,
    "hash":         30,
    "sha256_hash":  30,
    "md5_hash":     30,
    "sha1_hash":    30,
    "email":        21,
    "default":      14,
}

# Score thresholds
SCORE_FRESH    = 75   # above this = fresh
SCORE_AGING    = 40   # above this = aging
SCORE_STALE    = 0    # below SCORE_AGING = stale

# High-value sources get slower decay
SOURCE_DECAY_MULTIPLIER = {
    "cisa_kev":      0.3,  # KEV stays relevant much longer
    "threatfox":     0.7,
    "malwarebazaar": 0.8,
    "otx":           0.8,
    "feodo_tracker": 0.6,
    "default":       1.0,
}


def calculate_decay_score(
    ioc_type: str,
    source: str,
    created_at: str,
    confidence: float = 50,
    malware_family: str = "",
) -> float:
    """
    Calculate decay score (0-100) for an IOC.
    Uses exponential decay: score = 100 * 0.5^(age/halflife)
    Boosted by confidence and malware family presence.
    """
    # Parse created_at
    try:
        if "T" in (created_at or ""):
            dt = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
        else:
            dt = datetime.strptime(created_at, "%Y-%m-%d %H:%M:%S")
        # Ensure timezone-aware
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
    except Exception:
        return 50.0  # unknown age = neutral score

    now = datetime.now(timezone.utc)
    age_days = max(0, (now - dt).total_seconds() / 86400)

    # Get half-life for this type
    halflife = DECAY_HALFLIFE.get(ioc_type.lower(), DECAY_HALFLIFE["default"])

    # Apply source multiplier (KEV decays slower)
    multiplier = SOURCE_DECAY_MULTIPLIER.get(source.lower(), SOURCE_DECAY_MULTIPLIER["default"])
    effective_halflife = halflife / multiplier

    # Exponential decay
    score = 100.0 * math.pow(0.5, age_days / effective_halflife)

    # Boost for high confidence
    if confidence >= 90:
        score = min(100, score * 1.2)
    elif confidence >= 70:
        score = min(100, score * 1.1)

    # Boost for named malware family
    if malware_family and malware_family.lower() not in ("unknown", "unknown malware", ""):
        score = min(100, score * 1.15)

    return round(score, 2)


def run_decay_update(batch_size: int = 5000, verbose: bool = False) -> Dict:
    """
    Update decay scores for all IOCs in DB.
    Returns summary statistics.
    """
    init_db()
    conn = get_db()
    c = conn.cursor()

    # Get all IOCs
    c.execute("""
        SELECT id, type, source, created_at, confidence, malware_family
        FROM iocs
        ORDER BY created_at DESC
        LIMIT ?
    """, (batch_size,))
    rows = c.fetchall()

    fresh = aging = stale = 0
    updates = []

    for row in rows:
        score = calculate_decay_score(
            ioc_type=row["type"] or "default",
            source=row["source"] or "default",
            created_at=row["created_at"] or "",
            confidence=row["confidence"] or 50,
            malware_family=row["malware_family"] or "",
        )
        is_stale = 1 if score < SCORE_AGING else 0

        if score >= SCORE_FRESH:
            fresh += 1
        elif score >= SCORE_AGING:
            aging += 1
        else:
            stale += 1

        updates.append((score, is_stale, row["id"]))

    # Batch update
    c.executemany(
        "UPDATE iocs SET decay_score=?, is_stale=? WHERE id=?",
        updates
    )
    conn.commit()
    conn.close()

    result = {
        "total": len(rows),
        "fresh": fresh,
        "aging": aging,
        "stale": stale,
        "stale_pct": round(stale / max(len(rows), 1) * 100, 1),
    }
    if verbose:
        print(f"[+] Decay update: {fresh} fresh, {aging} aging, {stale} stale ({result['stale_pct']}%)")
    return result


def get_decay_stats() -> Dict:
    """Get current decay distribution from DB."""
    init_db()
    conn = get_db()
    c = conn.cursor()

    c.execute("""
        SELECT
            COUNT(*) as total,
            SUM(CASE WHEN decay_score >= 75 THEN 1 ELSE 0 END) as fresh,
            SUM(CASE WHEN decay_score >= 40 AND decay_score < 75 THEN 1 ELSE 0 END) as aging,
            SUM(CASE WHEN decay_score < 40 OR decay_score IS NULL THEN 1 ELSE 0 END) as stale,
            AVG(decay_score) as avg_score
        FROM iocs
    """)
    row = dict(c.fetchone())

    # Type breakdown
    c.execute("""
        SELECT type,
            COUNT(*) as count,
            AVG(decay_score) as avg_score,
            SUM(is_stale) as stale_count
        FROM iocs
        GROUP BY type
        ORDER BY count DESC
        LIMIT 10
    """)
    by_type = [dict(r) for r in c.fetchall()]

    # Source breakdown
    c.execute("""
        SELECT source,
            COUNT(*) as count,
            AVG(decay_score) as avg_score
        FROM iocs
        GROUP BY source
        ORDER BY avg_score DESC
        LIMIT 10
    """)
    by_source = [dict(r) for r in c.fetchall()]

    conn.close()
    return {
        "total": row["total"],
        "fresh": row["fresh"] or 0,
        "aging": row["aging"] or 0,
        "stale": row["stale"] or 0,
        "avg_score": round(row["avg_score"] or 0, 1),
        "by_type": by_type,
        "by_source": by_source,
    }


def get_fresh_iocs(limit: int = 500, ioc_type: str = None) -> List[Dict]:
    """Get highest-scoring (freshest) IOCs."""
    init_db()
    conn = get_db()
    c = conn.cursor()

    if ioc_type:
        c.execute("""
            SELECT value, type, source, confidence, malware_family,
                   decay_score, created_at
            FROM iocs
            WHERE type=? AND is_stale=0
            ORDER BY decay_score DESC LIMIT ?
        """, (ioc_type, limit))
    else:
        c.execute("""
            SELECT value, type, source, confidence, malware_family,
                   decay_score, created_at
            FROM iocs
            WHERE is_stale=0
            ORDER BY decay_score DESC LIMIT ?
        """, (limit,))

    rows = [dict(r) for r in c.fetchall()]
    conn.close()
    return rows
