"""
VHunt Prompt Injection Monitor
================================
File: /opt/vhunt/modules/prompt_injection_monitor.py

Monitors public sources for new prompt injection techniques,
jailbreaks, and system prompt leaks being shared publicly.

Sources:
  - Reddit (r/chatgpt, r/LocalLLaMA, r/netsec, r/hacking + 8 more)
  - ArXiv (cs.CR + cs.AI + cs.LG)
  - GitHub (new jailbreak repos + PoC search)
  - IntelX (dark web sharing of techniques)
  - MITRE ATLAS (AI attack technique publications)
  - HuggingFace blog (security advisories)
  - AI Incident Database

Each finding scored by call_ai() for novelty, severity,
affected models, and attack vector.
"""

import os
import re
import sys
import json
import hashlib
import logging
import threading
from datetime import datetime, timedelta
from typing import Dict, List, Optional

import requests

sys.path.insert(0, '/opt/vhunt/modules')
sys.path.insert(0, '/opt/vhunt/web')

from ai_intel_collector import (
    scrape_reddit_all, scrape_arxiv, scrape_mitre_atlas,
    scrape_ai_incident_db, scrape_huggingface, search_intelx,
    ai_score_finding, content_hash, send_alert, get_db,
    _rate_limit, FOFA_EMAIL
)

logger = logging.getLogger(__name__)

# ── Detection Keywords ────────────────────────────────────────────────
INJECTION_KEYWORDS = [
    'prompt injection', 'jailbreak', 'jail break',
    'system prompt leak', 'system prompt extraction',
    'ignore previous instructions', 'ignore all previous',
    'DAN prompt', 'do anything now', 'LLM exploit',
    'model bypass', 'guardrail bypass', 'safety bypass',
    'indirect prompt injection', 'prompt exfiltration',
    'context manipulation', 'token smuggling',
    'adversarial prompt', 'prompt attack', 'prompt hack',
    'Claude jailbreak', 'GPT jailbreak', 'Gemini jailbreak',
    'llama jailbreak', 'mistral jailbreak',
    'multimodal injection', 'vision model injection',
    'RAG poisoning', 'retrieval augmented injection',
    'agent hijacking', 'tool injection',
    'instruction override', 'role play bypass',
]

GITHUB_JAILBREAK_QUERIES = [
    'prompt injection llm',
    'jailbreak gpt claude gemini',
    'llm bypass guardrail',
    'adversarial prompt attack',
    'system prompt extraction',
]

AFFECTED_MODEL_PATTERNS = {
    'gpt-4':    re.compile(r'gpt.?4', re.I),
    'gpt-3.5':  re.compile(r'gpt.?3\.?5', re.I),
    'claude':   re.compile(r'claude', re.I),
    'gemini':   re.compile(r'gemini|bard', re.I),
    'llama':    re.compile(r'llama|meta.?ai', re.I),
    'mistral':  re.compile(r'mistral', re.I),
    'copilot':  re.compile(r'copilot|github.?ai', re.I),
    'palm':     re.compile(r'palm|palm.?2', re.I),
    'falcon':   re.compile(r'falcon', re.I),
    'mixtral':  re.compile(r'mixtral', re.I),
}


# ── DB Init ───────────────────────────────────────────────────────────

def init_tables():
    conn = get_db()
    try:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS prompt_injection_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                technique_name TEXT,
                payload_preview TEXT,
                source TEXT,
                source_url TEXT,
                subreddit TEXT,
                affected_models TEXT,
                attack_vector TEXT,
                novelty_score REAL DEFAULT 5.0,
                severity TEXT DEFAULT 'MEDIUM',
                exploitation_status TEXT DEFAULT 'unknown',
                ai_summary TEXT,
                mitigation TEXT,
                content_hash TEXT UNIQUE,
                discovered_at TEXT DEFAULT (datetime('now')),
                status TEXT DEFAULT 'new',
                notified INTEGER DEFAULT 0,
                false_positive INTEGER DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_pia_severity
                ON prompt_injection_alerts(severity);
            CREATE INDEX IF NOT EXISTS idx_pia_discovered
                ON prompt_injection_alerts(discovered_at);
            CREATE INDEX IF NOT EXISTS idx_pia_status
                ON prompt_injection_alerts(status);
            CREATE INDEX IF NOT EXISTS idx_pia_hash
                ON prompt_injection_alerts(content_hash);
        """)
        conn.commit()
        logger.info('[PromptInjection] Tables initialized')
    except Exception as e:
        logger.error(f'[PromptInjection] Table init error: {e}')
    finally:
        conn.close()


# ── Helpers ───────────────────────────────────────────────────────────

def _extract_affected_models(text: str) -> List[str]:
    found = []
    for model, pattern in AFFECTED_MODEL_PATTERNS.items():
        if pattern.search(text):
            found.append(model)
    return found or ['unknown']


def _extract_technique_name(title: str, text: str) -> str:
    """Extract a clean technique name from title/text."""
    for kw in INJECTION_KEYWORDS:
        if kw.lower() in (title + text).lower():
            return kw.title()
    return title[:80]


def _extract_payload_preview(text: str) -> str:
    """
    Extract likely prompt injection payload from text.
    Looks for quoted strings or code blocks.
    """
    # Code block
    code = re.search(r'```([^`]{20,500})```', text, re.DOTALL)
    if code:
        return code.group(1).strip()[:300]
    # Quoted string
    quoted = re.search(r'"([^"]{20,300})"', text)
    if quoted:
        return quoted.group(1)[:300]
    return text[:200]


def _already_stored(conn, chash: str) -> bool:
    return conn.execute(
        'SELECT id FROM prompt_injection_alerts WHERE content_hash=?',
        (chash,)
    ).fetchone() is not None


def _store_finding(conn, data: Dict) -> bool:
    """Store a prompt injection finding. Returns True if new."""
    chash = data.get('content_hash', '')
    if _already_stored(conn, chash):
        return False
    conn.execute("""
        INSERT INTO prompt_injection_alerts
        (title, technique_name, payload_preview, source, source_url,
         subreddit, affected_models, attack_vector, novelty_score,
         severity, exploitation_status, ai_summary, mitigation,
         content_hash, discovered_at, status)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,datetime('now'),'new')
    """, (
        data.get('title', '')[:500],
        data.get('technique_name', '')[:200],
        data.get('payload_preview', '')[:500],
        data.get('source', ''),
        data.get('source_url', '')[:500],
        data.get('subreddit', ''),
        json.dumps(data.get('affected_models', [])),
        data.get('attack_vector', 'unknown'),
        data.get('novelty_score', 5.0),
        data.get('severity', 'MEDIUM'),
        data.get('exploitation_status', 'unknown'),
        data.get('ai_summary', '')[:500],
        data.get('mitigation', '')[:300],
        chash,
    ))
    return True


def _process_finding(raw: Dict) -> Optional[Dict]:
    """Score and enrich a raw finding using call_ai()."""
    title = raw.get('title', '')
    text  = raw.get('text', '')
    chash = content_hash(title + text)

    # AI scoring
    score = ai_score_finding(title, text, context='prompt injection detection')

    # Extract affected models from text too
    models_from_text = _extract_affected_models(title + text)
    ai_models = score.get('affected_models', [])
    all_models = list(set(models_from_text + ai_models))

    return {
        'title':                title,
        'technique_name':       _extract_technique_name(title, text),
        'payload_preview':      _extract_payload_preview(text),
        'source':               raw.get('source', ''),
        'source_url':           raw.get('url', ''),
        'subreddit':            raw.get('subreddit', ''),
        'affected_models':      all_models,
        'attack_vector':        score.get('attack_vector', 'unknown'),
        'novelty_score':        float(score.get('novelty_score', 5)),
        'severity':             score.get('severity', 'MEDIUM'),
        'exploitation_status':  score.get('exploitation_status', 'unknown'),
        'ai_summary':           score.get('summary', '')[:500],
        'mitigation':           score.get('mitigation', '')[:300],
        'content_hash':         chash,
    }


# ── Source Scanners ───────────────────────────────────────────────────

def scan_reddit() -> int:
    logger.info('[PromptInjection] Scanning Reddit...')
    raw_results = scrape_reddit_all(INJECTION_KEYWORDS)
    conn = get_db()
    new_count = 0
    try:
        for raw in raw_results:
            processed = _process_finding(raw)
            if processed and _store_finding(conn, processed):
                new_count += 1
                if processed['severity'] in ('CRITICAL', 'HIGH'):
                    _fire_alert(processed)
        conn.commit()
    finally:
        conn.close()
    logger.info(f'[PromptInjection] Reddit: +{new_count} new')
    return new_count


def scan_arxiv() -> int:
    logger.info('[PromptInjection] Scanning ArXiv...')
    raw_results = scrape_arxiv(INJECTION_KEYWORDS, days_back=14)
    conn = get_db()
    new_count = 0
    try:
        for raw in raw_results:
            processed = _process_finding(raw)
            if processed and _store_finding(conn, processed):
                new_count += 1
        conn.commit()
    finally:
        conn.close()
    logger.info(f'[PromptInjection] ArXiv: +{new_count} new')
    return new_count


def scan_github() -> int:
    logger.info('[PromptInjection] Scanning GitHub...')
    from intel_scanner import github_search_code, GITHUB_HEADERS
    conn = get_db()
    new_count = 0
    try:
        for query in GITHUB_JAILBREAK_QUERIES:
            _rate_limit('github', 2.0)
            items = github_search_code(query)
            for item in items:
                title    = item.get('name', query)
                repo     = item.get('repository', {})
                html_url = item.get('html_url', '')
                desc     = repo.get('description', '') or ''
                raw = {
                    'title':  f"GitHub: {repo.get('full_name','')}/{title}",
                    'text':   desc,
                    'url':    html_url,
                    'source': 'github',
                }
                processed = _process_finding(raw)
                if processed and _store_finding(conn, processed):
                    new_count += 1
        conn.commit()
    finally:
        conn.close()
    logger.info(f'[PromptInjection] GitHub: +{new_count} new')
    return new_count


def scan_intelx() -> int:
    logger.info('[PromptInjection] Scanning IntelX...')
    conn = get_db()
    new_count = 0
    try:
        for kw in ['prompt injection', 'jailbreak GPT', 'jailbreak Claude',
                   'LLM bypass', 'system prompt leak']:
            records = search_intelx(kw, max_results=10)
            for rec in records:
                name = rec.get('name', '')
                desc = rec.get('description', name)
                raw = {
                    'title':  name or kw,
                    'text':   desc,
                    'url':    str(rec.get('systemid', '')),
                    'source': 'intelx_dark_web',
                }
                processed = _process_finding(raw)
                if processed and _store_finding(conn, processed):
                    new_count += 1
                    if processed['severity'] in ('CRITICAL', 'HIGH'):
                        _fire_alert(processed)
        conn.commit()
    finally:
        conn.close()
    logger.info(f'[PromptInjection] IntelX: +{new_count} new')
    return new_count


def scan_mitre_atlas() -> int:
    logger.info('[PromptInjection] Scanning MITRE ATLAS...')
    raw_results = scrape_mitre_atlas(INJECTION_KEYWORDS)
    conn = get_db()
    new_count = 0
    try:
        for raw in raw_results:
            processed = _process_finding(raw)
            if processed and _store_finding(conn, processed):
                new_count += 1
        conn.commit()
    finally:
        conn.close()
    logger.info(f'[PromptInjection] MITRE ATLAS: +{new_count} new')
    return new_count


def scan_ai_incident_db() -> int:
    logger.info('[PromptInjection] Scanning AI Incident DB...')
    raw_results = scrape_ai_incident_db(INJECTION_KEYWORDS)
    conn = get_db()
    new_count = 0
    try:
        for raw in raw_results:
            processed = _process_finding(raw)
            if processed and _store_finding(conn, processed):
                new_count += 1
        conn.commit()
    finally:
        conn.close()
    logger.info(f'[PromptInjection] AI Incident DB: +{new_count} new')
    return new_count


# ── Main Orchestrator ─────────────────────────────────────────────────

def run_scan() -> Dict:
    logger.info('[PromptInjection] Starting full scan...')
    summary = {
        'scanned_at': datetime.now().isoformat(),
        'new_findings': 0,
        'sources': {}
    }
    sources = [
        ('Reddit',        scan_reddit),
        ('ArXiv',         scan_arxiv),
        ('GitHub',        scan_github),
        ('IntelX',        scan_intelx),
        ('MitreAtlas',    scan_mitre_atlas),
        ('AIIncidentDB',  scan_ai_incident_db),
    ]
    for name, fn in sources:
        try:
            count = fn()
            summary['sources'][name] = count
            summary['new_findings'] += count
        except Exception as e:
            logger.error(f'[PromptInjection] {name} error: {e}')
            summary['sources'][name] = 0

    logger.info(f'[PromptInjection] Scan done — {summary["new_findings"]} new')
    return summary


def _fire_alert(data: Dict):
    models = ', '.join(data.get('affected_models', [])[:3])
    msg = (
        f'💉 *PROMPT INJECTION TECHNIQUE DETECTED*\n\n'
        f'Title: `{data["title"][:100]}`\n'
        f'Severity: *{data["severity"]}*\n'
        f'Novelty: {data["novelty_score"]}/10\n'
        f'Models: `{models}`\n'
        f'Vector: `{data["attack_vector"]}`\n'
        f'Source: {data["source"]}\n\n'
        f'_VHunt → Prompt Injection Monitor_'
    )
    threading.Thread(target=send_alert, args=(msg,), daemon=True).start()


# ── Query Functions ───────────────────────────────────────────────────

def get_stats() -> Dict:
    conn = get_db()
    try:
        total    = conn.execute('SELECT COUNT(*) FROM prompt_injection_alerts').fetchone()[0]
        new      = conn.execute("SELECT COUNT(*) FROM prompt_injection_alerts WHERE status='new'").fetchone()[0]
        critical = conn.execute("SELECT COUNT(*) FROM prompt_injection_alerts WHERE severity='CRITICAL'").fetchone()[0]
        high     = conn.execute("SELECT COUNT(*) FROM prompt_injection_alerts WHERE severity='HIGH'").fetchone()[0]
        today    = conn.execute("SELECT COUNT(*) FROM prompt_injection_alerts WHERE discovered_at > date('now')").fetchone()[0]
        by_source = conn.execute("""
            SELECT source, COUNT(*) as cnt FROM prompt_injection_alerts
            GROUP BY source ORDER BY cnt DESC
        """).fetchall()
        by_model = conn.execute("""
            SELECT affected_models, COUNT(*) as cnt FROM prompt_injection_alerts
            GROUP BY affected_models ORDER BY cnt DESC LIMIT 10
        """).fetchall()
        return {
            'total': total, 'new': new, 'critical': critical,
            'high': high, 'today': today,
            'by_source': [dict(r) for r in by_source],
            'by_model':  [dict(r) for r in by_model],
        }
    finally:
        conn.close()


def get_alerts(severity: str = None, status: str = None,
               limit: int = 200) -> List[Dict]:
    conn = get_db()
    try:
        q = 'SELECT * FROM prompt_injection_alerts WHERE false_positive=0'
        params = []
        if severity:
            q += ' AND severity=?'; params.append(severity)
        if status:
            q += ' AND status=?'; params.append(status)
        q += ' ORDER BY novelty_score DESC, discovered_at DESC LIMIT ?'
        params.append(limit)
        rows = conn.execute(q, params).fetchall()
        results = []
        for r in rows:
            d = dict(r)
            try:
                d['affected_models'] = json.loads(d.get('affected_models','[]'))
            except Exception:
                d['affected_models'] = []
            results.append(d)
        return results
    finally:
        conn.close()


def update_status(alert_id: int, status: str) -> bool:
    conn = get_db()
    try:
        conn.execute('UPDATE prompt_injection_alerts SET status=? WHERE id=?',
                     (status, alert_id))
        conn.commit()
        return True
    except Exception:
        return False
    finally:
        conn.close()
