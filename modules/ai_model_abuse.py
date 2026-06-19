"""
VHunt AI Model Abuse Detection
================================
File: /opt/vhunt/modules/ai_model_abuse.py

CVE-style tracking for AI model vulnerabilities and abuse.
Monitors public sources for reports of AI models being
exploited, abused, or manipulated in the wild.

Advanced Sources:
  - MITRE ATLAS        (AI attack framework)
  - AI Incident DB     (real-world incidents)
  - NVD CVE API        (ML library CVEs)
  - ArXiv cs.CR+cs.AI  (research papers)
  - GitHub Advisories  (ML framework vulns)
  - HuggingFace        (model security advisories)
  - Reddit             (community reports)
  - CERT/CC            (AI security advisories)
  - Exploit-DB         (AI-related PoCs)
  - PacketStorm        (security news)
  - FullDisclosure     (mailing list)
  - OSV.dev            (open source vuln DB)
  - Snyk Vuln DB       (open source)
  - OpenCVE            (CVE tracking)
  - Google Project Zero (blog/advisories)
  - Vendor Security Pages (OpenAI, Anthropic, Meta AI)
"""

import re
import sys
import json
import time
import logging
import threading
import feedparser
import requests
from datetime import datetime, timedelta
from typing import Dict, List, Optional

sys.path.insert(0, '/opt/vhunt/modules')
sys.path.insert(0, '/opt/vhunt/web')

from ai_intel_collector import (
    scrape_reddit_all, scrape_arxiv, scrape_mitre_atlas,
    scrape_ai_incident_db, scrape_huggingface, fetch_ai_cves,
    search_intelx, ai_score_finding, content_hash,
    send_alert, get_db, _rate_limit
)

logger = logging.getLogger(__name__)

# ── Keywords ──────────────────────────────────────────────────────────
ABUSE_KEYWORDS = [
    'AI model vulnerability', 'LLM vulnerability', 'model exploit',
    'AI security flaw', 'neural network attack', 'model poisoning',
    'training data poisoning', 'model inversion attack',
    'membership inference', 'adversarial example', 'adversarial attack',
    'model stealing', 'model extraction', 'AI supply chain attack',
    'malicious model weights', 'backdoor attack', 'trojan AI',
    'model backdoor', 'data poisoning', 'byzantine attack',
    'gradient leakage', 'gradient inversion', 'federated learning attack',
    'diffusion model exploit', 'stable diffusion vulnerability',
    'LLM exploit', 'ChatGPT vulnerability', 'Claude vulnerability',
    'Gemini exploit', 'Llama vulnerability', 'model abuse',
    'AI model CVE', 'tensorflow vulnerability', 'pytorch vulnerability',
    'transformers vulnerability', 'langchain vulnerability',
    'huggingface vulnerability', 'safetensors exploit',
    'pickle exploit', 'model weight manipulation',
    'RLHF poisoning', 'reward hacking', 'specification gaming',
]

ABUSE_CATEGORIES = {
    'training_data_poisoning': 'Malicious data injected into training set',
    'model_inversion':         'Private training data extracted from model',
    'membership_inference':    'Training data membership revealed',
    'adversarial_example':     'Crafted inputs designed to fool model',
    'model_stealing':          'Model weights or behavior copied',
    'prompt_injection':        'Prompt-based control hijacking',
    'supply_chain':            'Malicious weights or packages distributed',
    'jailbreak_in_wild':       'Active jailbreak exploitation confirmed',
    'backdoor_trojan':         'Hidden trigger planted in model',
    'gradient_attack':         'Gradient-based privacy attack',
    'rlhf_poisoning':          'Reinforcement learning reward manipulation',
    'weight_manipulation':     'Model weights tampered after training',
    'plugin_tool_abuse':       'Plugin/tool system exploited',
    'context_overflow':        'Context window manipulation',
    'data_extraction':         'Sensitive data extracted from model memory',
}

# Advanced open source feeds
ADVANCED_FEEDS = [
    # Security RSS feeds
    ('https://feeds.feedburner.com/TheHackersNews',          'hackernews'),
    ('https://www.bleepingcomputer.com/feed/',               'bleepingcomputer'),
    ('https://threatpost.com/feed/',                         'threatpost'),
    ('https://www.darkreading.com/rss.xml',                  'darkreading'),
    ('https://www.securityweek.com/feed/',                   'securityweek'),
    ('https://www.infosecurity-magazine.com/rss/news/',      'infosecurity'),
    ('https://isc.sans.edu/rssfeed_full.xml',                'sans_isc'),
    ('https://www.schneier.com/feed/atom/',                  'schneier'),
    ('https://krebsonsecurity.com/feed/',                    'krebs'),
    ('https://googleprojectzero.blogspot.com/feeds/posts/default', 'project_zero'),
    # AI-specific
    ('https://openai.com/blog/rss/',                         'openai_blog'),
    ('https://www.anthropic.com/news/rss',                   'anthropic_news'),
    ('https://ai.meta.com/blog/rss/',                        'meta_ai'),
    ('https://deepmind.google/blog/rss/',                    'deepmind'),
    ('https://huggingface.co/blog/feed.xml',                 'huggingface'),
    # Vulnerability DBs
    ('https://osv.dev/feed.xml',                             'osv_dev'),
    ('https://snyk.io/blog/feed/',                           'snyk'),
]


def init_tables():
    conn = get_db()
    try:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS ai_model_vulns (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                vuln_title TEXT NOT NULL,
                model_name TEXT,
                model_vendor TEXT,
                vuln_type TEXT,
                abuse_category TEXT,
                description TEXT,
                severity TEXT DEFAULT 'HIGH',
                cvss_equivalent REAL DEFAULT 0.0,
                source_url TEXT,
                source_type TEXT,
                cve_id TEXT,
                exploitation_status TEXT DEFAULT 'unknown',
                mitigation_available INTEGER DEFAULT 0,
                mitigation_text TEXT,
                affected_versions TEXT,
                ai_summary TEXT,
                content_hash TEXT UNIQUE,
                reported_at TEXT DEFAULT (datetime('now')),
                status TEXT DEFAULT 'new',
                notified INTEGER DEFAULT 0,
                false_positive INTEGER DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_amv_severity
                ON ai_model_vulns(severity);
            CREATE INDEX IF NOT EXISTS idx_amv_model
                ON ai_model_vulns(model_name);
            CREATE INDEX IF NOT EXISTS idx_amv_reported
                ON ai_model_vulns(reported_at);
            CREATE INDEX IF NOT EXISTS idx_amv_hash
                ON ai_model_vulns(content_hash);
            CREATE INDEX IF NOT EXISTS idx_amv_cve
                ON ai_model_vulns(cve_id);
        """)
        conn.commit()
        logger.info('[AIModelAbuse] Tables initialized')
    except Exception as e:
        logger.error(f'[AIModelAbuse] Table init error: {e}')
    finally:
        conn.close()


# ── Advanced Source Scrapers ──────────────────────────────────────────

def scrape_security_feeds() -> List[Dict]:
    """Scrape all advanced security RSS feeds for AI vulnerability content."""
    results = []
    kw_lower = [k.lower() for k in ABUSE_KEYWORDS[:20]]

    for feed_url, source_name in ADVANCED_FEEDS:
        _rate_limit(f'feed_{source_name}', 2.0)
        try:
            feed = feedparser.parse(feed_url)
            for entry in feed.entries[:15]:
                title   = entry.get('title', '')
                summary = entry.get('summary', entry.get('description', ''))
                combined = (title + ' ' + summary).lower()
                if any(kw in combined for kw in kw_lower):
                    results.append({
                        'title':   title,
                        'text':    summary[:2000],
                        'url':     entry.get('link', ''),
                        'source':  source_name,
                        'published': entry.get('published', ''),
                    })
        except Exception as e:
            logger.debug(f'[AIModelAbuse] Feed error {source_name}: {e}')

    return results


def scrape_exploit_db() -> List[Dict]:
    """Search Exploit-DB for AI/ML related exploits."""
    _rate_limit('exploitdb', 3.0)
    results = []
    try:
        for term in ['tensorflow', 'pytorch', 'langchain', 'llm', 'ollama']:
            r = requests.get(
                f'https://www.exploit-db.com/search',
                params={'q': term, 'type': 'webapps'},
                headers={'User-Agent': 'VHunt-CTI/5.0',
                         'Accept': 'application/json'},
                timeout=15
            )
            if r.status_code == 200:
                try:
                    data = r.json()
                    for item in data.get('data', [])[:5]:
                        results.append({
                            'title':  item.get('description', term),
                            'text':   item.get('description', ''),
                            'url':    f"https://www.exploit-db.com/exploits/{item.get('id','')}",
                            'source': 'exploit_db',
                            'cve_id': item.get('cve', ''),
                        })
                except Exception:
                    pass
    except Exception as e:
        logger.debug(f'[AIModelAbuse] ExploitDB error: {e}')
    return results


def scrape_osv_dev() -> List[Dict]:
    """Query OSV.dev for ML library vulnerabilities."""
    _rate_limit('osv', 3.0)
    results = []
    packages = [
        ('PyPI', 'tensorflow'), ('PyPI', 'torch'), ('PyPI', 'langchain'),
        ('PyPI', 'transformers'), ('PyPI', 'gradio'), ('PyPI', 'ollama'),
        ('PyPI', 'anthropic'), ('PyPI', 'openai'), ('PyPI', 'chromadb'),
        ('PyPI', 'llama-index'), ('PyPI', 'autogen'), ('PyPI', 'crewai'),
    ]
    try:
        for ecosystem, pkg_name in packages:
            _rate_limit('osv', 2.0)
            r = requests.post(
                'https://api.osv.dev/v1/query',
                json={'package': {'name': pkg_name, 'ecosystem': ecosystem}},
                timeout=15
            )
            if r.status_code == 200:
                vulns = r.json().get('vulns', [])
                for v in vulns[:3]:
                    affected = v.get('affected', [{}])
                    versions = []
                    for a in affected[:1]:
                        for r_range in a.get('ranges', []):
                            for ev in r_range.get('events', []):
                                if 'introduced' in ev:
                                    versions.append(f">={ev['introduced']}")
                    results.append({
                        'title':    v.get('summary', f'{pkg_name} vulnerability'),
                        'text':     v.get('details', '')[:1000],
                        'url':      f"https://osv.dev/vulnerability/{v.get('id','')}",
                        'source':   'osv_dev',
                        'cve_id':   next((a for a in v.get('aliases', [])
                                          if a.startswith('CVE-')), ''),
                        'package':  pkg_name,
                        'versions': ', '.join(versions[:3]),
                    })
    except Exception as e:
        logger.debug(f'[AIModelAbuse] OSV.dev error: {e}')
    return results


def scrape_github_advisories() -> List[Dict]:
    """Fetch GitHub Security Advisories for ML packages."""
    _rate_limit('github_advisory', 3.0)
    results = []
    try:
        from intel_scanner import GITHUB_HEADERS
        ecosystems = ['pip']
        packages = ['tensorflow', 'torch', 'langchain', 'transformers',
                    'gradio', 'mlflow', 'ray', 'paddlepaddle']
        for pkg in packages:
            _rate_limit('github', 2.0)
            r = requests.get(
                'https://api.github.com/advisories',
                headers=GITHUB_HEADERS,
                params={
                    'ecosystem': 'pip',
                    'package': pkg,
                    'per_page': 5,
                },
                timeout=15
            )
            if r.status_code == 200:
                for adv in r.json():
                    results.append({
                        'title':   adv.get('summary', ''),
                        'text':    adv.get('description', '')[:1500],
                        'url':     adv.get('html_url', ''),
                        'source':  'github_advisory',
                        'cve_id':  adv.get('cve_id', ''),
                        'severity': adv.get('severity', 'medium').upper(),
                        'cvss':    adv.get('cvss', {}).get('score', 0.0),
                    })
    except Exception as e:
        logger.debug(f'[AIModelAbuse] GitHub Advisory error: {e}')
    return results


def scrape_snyk_vuln_db() -> List[Dict]:
    """Query Snyk vulnerability DB for AI/ML packages."""
    _rate_limit('snyk', 3.0)
    results = []
    try:
        for pkg in ['tensorflow', 'torch', 'langchain', 'transformers']:
            r = requests.get(
                f'https://security.snyk.io/api/listing?search={pkg}&type=pip',
                headers={'User-Agent': 'VHunt-CTI/5.0'},
                timeout=15
            )
            if r.status_code == 200:
                try:
                    data = r.json()
                    for item in (data.get('vulnerabilities') or
                                 data.get('data') or [])[:3]:
                        results.append({
                            'title':  item.get('title', f'{pkg} vulnerability'),
                            'text':   item.get('description', '')[:1000],
                            'url':    f"https://security.snyk.io/vuln/{item.get('id','')}",
                            'source': 'snyk',
                            'cve_id': item.get('identifiers', {}).get('CVE', [''])[0],
                        })
                except Exception:
                    pass
    except Exception as e:
        logger.debug(f'[AIModelAbuse] Snyk error: {e}')
    return results


def scrape_packetstorm() -> List[Dict]:
    """Scrape PacketStorm Security for AI-related advisories."""
    _rate_limit('packetstorm', 3.0)
    results = []
    try:
        feed = feedparser.parse('https://rss.packetstormsecurity.com/')
        kw_lower = [k.lower() for k in ABUSE_KEYWORDS[:15]]
        for entry in feed.entries[:30]:
            title   = entry.get('title', '')
            summary = entry.get('summary', '')
            if any(kw in (title + summary).lower() for kw in kw_lower):
                results.append({
                    'title':  title,
                    'text':   summary[:1000],
                    'url':    entry.get('link', ''),
                    'source': 'packetstorm',
                })
    except Exception as e:
        logger.debug(f'[AIModelAbuse] PacketStorm error: {e}')
    return results


def scrape_vendor_security_pages() -> List[Dict]:
    """Scrape official vendor security advisory pages."""
    _rate_limit('vendor', 3.0)
    results = []
    vendor_feeds = [
        ('https://openai.com/security/advisories/rss', 'openai_security'),
        ('https://github.com/openai/openai-python/security/advisories.atom', 'openai_github'),
        ('https://github.com/huggingface/transformers/security/advisories.atom', 'hf_transformers'),
        ('https://github.com/langchain-ai/langchain/security/advisories.atom', 'langchain_security'),
        ('https://github.com/ollama/ollama/security/advisories.atom', 'ollama_security'),
        ('https://github.com/chroma-core/chroma/security/advisories.atom', 'chroma_security'),
    ]
    for feed_url, source in vendor_feeds:
        try:
            _rate_limit(f'vendor_{source}', 2.0)
            feed = feedparser.parse(feed_url)
            for entry in feed.entries[:5]:
                results.append({
                    'title':  entry.get('title', ''),
                    'text':   entry.get('summary', '')[:1500],
                    'url':    entry.get('link', ''),
                    'source': source,
                })
        except Exception as e:
            logger.debug(f'[AIModelAbuse] Vendor feed error {source}: {e}')
    return results


# ── Processing ────────────────────────────────────────────────────────

def _classify_abuse_category(title: str, text: str) -> str:
    combined = (title + ' ' + text).lower()
    for cat, desc in ABUSE_CATEGORIES.items():
        cat_words = cat.replace('_', ' ').split()
        if sum(1 for w in cat_words if w in combined) >= 1:
            return cat
    return 'other'


def _extract_model_info(title: str, text: str) -> tuple:
    """Extract model name and vendor from text."""
    combined = (title + ' ' + text).lower()
    model_map = {
        'gpt-4':        'OpenAI',
        'gpt-3.5':      'OpenAI',
        'chatgpt':      'OpenAI',
        'claude':       'Anthropic',
        'gemini':       'Google',
        'bard':         'Google',
        'llama':        'Meta',
        'mistral':      'Mistral AI',
        'mixtral':      'Mistral AI',
        'falcon':       'TII',
        'tensorflow':   'Google',
        'pytorch':      'Meta/PyTorch',
        'langchain':    'LangChain AI',
        'transformers': 'HuggingFace',
        'gradio':       'HuggingFace',
        'ollama':       'Ollama',
        'stable diffusion': 'StabilityAI',
        'copilot':      'Microsoft',
        'dall-e':       'OpenAI',
    }
    for model, vendor in model_map.items():
        if model in combined:
            return model, vendor
    return 'unknown', 'unknown'


def _already_stored(conn, chash: str) -> bool:
    return conn.execute(
        'SELECT id FROM ai_model_vulns WHERE content_hash=?', (chash,)
    ).fetchone() is not None


def _process_and_store(raw: Dict) -> bool:
    """Score, enrich, and store a finding. Returns True if new."""
    title  = raw.get('title', '')
    text   = raw.get('text', '')
    chash  = content_hash(title + text)

    conn = get_db()
    try:
        if _already_stored(conn, chash):
            return False

        score  = ai_score_finding(title, text, context='AI model vulnerability')
        model_name, vendor = _extract_model_info(title, text)
        category = _classify_abuse_category(title, text)

        # CVSS equivalent from score or provided
        cvss = float(raw.get('cvss', 0.0))
        if cvss == 0.0:
            sev = score.get('severity', 'MEDIUM')
            cvss = {'CRITICAL': 9.0, 'HIGH': 7.5,
                    'MEDIUM': 5.0, 'LOW': 3.0}.get(sev, 5.0)

        mitigation = score.get('mitigation', 'none known')
        has_mit = 0 if mitigation.lower() in ('none', 'none known', 'unknown') else 1

        conn.execute("""
            INSERT INTO ai_model_vulns
            (vuln_title, model_name, model_vendor, vuln_type,
             abuse_category, description, severity, cvss_equivalent,
             source_url, source_type, cve_id, exploitation_status,
             mitigation_available, mitigation_text, ai_summary,
             content_hash, reported_at, status)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,datetime('now'),'new')
        """, (
            title[:500], model_name, vendor,
            score.get('attack_vector', 'unknown'),
            category,
            text[:2000],
            score.get('severity', 'HIGH'),
            cvss,
            raw.get('url', '')[:500],
            raw.get('source', ''),
            raw.get('cve_id', ''),
            score.get('exploitation_status', 'unknown'),
            has_mit, mitigation[:300],
            score.get('summary', '')[:500],
            chash,
        ))
        conn.commit()

        # Alert on high severity
        if score.get('severity') in ('CRITICAL', 'HIGH'):
            _fire_alert(title, model_name, score.get('severity'),
                        raw.get('url', ''), raw.get('cve_id', ''))
        return True
    except Exception as e:
        logger.error(f'[AIModelAbuse] Store error: {e}')
        return False
    finally:
        conn.close()


def _fire_alert(title: str, model: str, severity: str,
                url: str, cve_id: str):
    cve_str = f'\nCVE: `{cve_id}`' if cve_id else ''
    msg = (
        f'🤖 *AI MODEL VULNERABILITY DETECTED*\n\n'
        f'Title: `{title[:120]}`\n'
        f'Model: `{model}`\n'
        f'Severity: *{severity}*{cve_str}\n'
        f'Source: {url[:100]}\n\n'
        f'_VHunt → AI Threats_'
    )
    threading.Thread(target=send_alert, args=(msg,), daemon=True).start()


# ── Main Orchestrator ─────────────────────────────────────────────────

def run_scan() -> Dict:
    logger.info('[AIModelAbuse] Starting full scan...')
    summary = {
        'scanned_at': datetime.now().isoformat(),
        'new_vulns': 0, 'sources': {}
    }

    all_sources = [
        ('SecurityFeeds',   scrape_security_feeds),
        ('OSV.dev',         scrape_osv_dev),
        ('GitHubAdvisory',  scrape_github_advisories),
        ('ExploitDB',       scrape_exploit_db),
        ('Snyk',            scrape_snyk_vuln_db),
        ('PacketStorm',     scrape_packetstorm),
        ('VendorPages',     scrape_vendor_security_pages),
        ('NVD_CVE',         fetch_ai_cves),
        ('ArXiv',           lambda: scrape_arxiv(ABUSE_KEYWORDS, 14)),
        ('MitreAtlas',      lambda: scrape_mitre_atlas(ABUSE_KEYWORDS)),
        ('AIIncidentDB',    lambda: scrape_ai_incident_db(ABUSE_KEYWORDS)),
        ('IntelX',          lambda: _scan_intelx()),
    ]

    for name, fn in all_sources:
        try:
            raw_results = fn()
            count = 0
            for raw in raw_results:
                if _process_and_store(raw):
                    count += 1
            summary['sources'][name] = count
            summary['new_vulns'] += count
        except Exception as e:
            logger.error(f'[AIModelAbuse] {name} error: {e}')
            summary['sources'][name] = 0

    logger.info(f'[AIModelAbuse] Done — {summary["new_vulns"]} new')
    return summary


def _scan_intelx() -> List[Dict]:
    results = []
    for q in ['AI model vulnerability', 'LLM exploit', 'GPT vulnerability']:
        for rec in search_intelx(q, max_results=10):
            results.append({
                'title':  rec.get('name', q),
                'text':   rec.get('description', '')[:1000],
                'url':    str(rec.get('systemid', '')),
                'source': 'intelx',
            })
    return results


# ── Query Functions ───────────────────────────────────────────────────

def get_stats() -> Dict:
    conn = get_db()
    try:
        total    = conn.execute('SELECT COUNT(*) FROM ai_model_vulns').fetchone()[0]
        new      = conn.execute("SELECT COUNT(*) FROM ai_model_vulns WHERE status='new'").fetchone()[0]
        critical = conn.execute("SELECT COUNT(*) FROM ai_model_vulns WHERE severity='CRITICAL'").fetchone()[0]
        high     = conn.execute("SELECT COUNT(*) FROM ai_model_vulns WHERE severity='HIGH'").fetchone()[0]
        today    = conn.execute("SELECT COUNT(*) FROM ai_model_vulns WHERE reported_at > date('now')").fetchone()[0]
        active   = conn.execute("SELECT COUNT(*) FROM ai_model_vulns WHERE exploitation_status='active'").fetchone()[0]
        by_model = conn.execute("""
            SELECT model_name, COUNT(*) as cnt FROM ai_model_vulns
            GROUP BY model_name ORDER BY cnt DESC LIMIT 10
        """).fetchall()
        by_cat = conn.execute("""
            SELECT abuse_category, COUNT(*) as cnt FROM ai_model_vulns
            GROUP BY abuse_category ORDER BY cnt DESC LIMIT 10
        """).fetchall()
        return {
            'total': total, 'new': new, 'critical': critical,
            'high': high, 'today': today, 'active_exploitation': active,
            'by_model': [dict(r) for r in by_model],
            'by_category': [dict(r) for r in by_cat],
        }
    finally:
        conn.close()


def get_vulns(severity: str = None, model_name: str = None,
              exploitation_status: str = None,
              limit: int = 200) -> List[Dict]:
    conn = get_db()
    try:
        q = 'SELECT * FROM ai_model_vulns WHERE false_positive=0'
        params = []
        if severity:
            q += ' AND severity=?'; params.append(severity)
        if model_name:
            q += ' AND model_name=?'; params.append(model_name)
        if exploitation_status:
            q += ' AND exploitation_status=?'; params.append(exploitation_status)
        q += ' ORDER BY cvss_equivalent DESC, reported_at DESC LIMIT ?'
        params.append(limit)
        return [dict(r) for r in conn.execute(q, params).fetchall()]
    finally:
        conn.close()


def update_status(vuln_id: int, status: str) -> bool:
    conn = get_db()
    try:
        conn.execute('UPDATE ai_model_vulns SET status=? WHERE id=?',
                     (status, vuln_id))
        conn.commit()
        return True
    except Exception:
        return False
    finally:
        conn.close()
