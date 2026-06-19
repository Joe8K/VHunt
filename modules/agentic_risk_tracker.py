"""
VHunt Agentic Workflow Risk Tracker
=====================================
File: /opt/vhunt/modules/agentic_risk_tracker.py

Monitors public reports of AI agents being manipulated,
hijacked, or causing unintended harm. Feeds confirmed
signals into VHunt's prediction_engine_v2.py.

Advanced Sources:
  - ArXiv cs.AI + cs.MA (multi-agent papers)
  - AI Incident Database (agent incidents)
  - MITRE ATLAS (agent attack techniques)
  - Reddit (r/LocalLLaMA, r/MachineLearning, r/artificial)
  - GitHub (agent exploit PoCs, red-team repos)
  - Security blogs (via RSS)
  - HackerNews (via Algolia API - no key needed)
  - DEF CON / BlackHat archives
  - Agent framework GitHub issues (LangChain, AutoGen, CrewAI)
  - Twitter/X via Nitter RSS (no API key needed)
  - Security researcher blogs
  - InfoSec Exchange Mastodon (ActivityPub public)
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
    scrape_ai_incident_db, search_intelx, ai_score_finding,
    content_hash, send_alert, get_db, feed_prediction_engine,
    _rate_limit
)

logger = logging.getLogger(__name__)

# ── Keywords ──────────────────────────────────────────────────────────
AGENT_KEYWORDS = [
    'AI agent hijacking', 'agent manipulation', 'agentic AI attack',
    'agent workflow exploit', 'LLM agent attack', 'autonomous agent risk',
    'goal hijacking', 'tool abuse agent', 'agent memory poisoning',
    'context window attack agent', 'multi-agent attack',
    'human in loop bypass', 'agent resource exhaustion',
    'agent data exfiltration', 'agent prompt injection',
    'AutoGen exploit', 'LangChain agent attack', 'CrewAI exploit',
    'AutoGPT exploit', 'BabyAGI attack', 'agent red team',
    'agentic jailbreak', 'agent tool injection',
    'computer use exploit', 'browser agent attack',
    'code interpreter exploit', 'function calling exploit',
    'MCP attack', 'MCP exploit', 'model context protocol attack',
    'agent orchestration attack', 'agent supply chain',
    'AI agent security', 'agent vulnerability',
    'autonomous system attack', 'AI pipeline attack',
]

AGENT_RISK_TYPES = {
    'goal_hijacking':       'Agent redirected to attacker-controlled goals',
    'tool_abuse':           'Agent manipulated to misuse available tools',
    'memory_poisoning':     'Agent long-term memory corrupted by adversary',
    'context_overflow':     'Context window manipulation to override instructions',
    'multi_agent_attack':   'Attack propagates across multi-agent network',
    'human_loop_bypass':    'Human-in-the-loop approval step circumvented',
    'resource_exhaustion':  'Agent caused runaway API/compute consumption',
    'data_exfiltration':    'Agent used as exfil channel via tools/APIs',
    'prompt_injection':     'Indirect prompt injection through agent inputs',
    'tool_injection':       'Malicious tool registered in agent environment',
    'mcp_exploitation':     'MCP server/client exploitation',
    'supply_chain':         'Malicious agent plugin or dependency',
    'orchestration_attack': 'Agent orchestrator compromised or bypassed',
    'code_execution':       'Agent-generated code exploited for RCE',
}

# Agent framework repos to monitor for security issues
AGENT_FRAMEWORK_REPOS = [
    ('langchain-ai', 'langchain'),
    ('microsoft',    'autogen'),
    ('joaomdmoura',  'crewAI'),
    ('Significant-Gravitas', 'AutoGPT'),
    ('hwchase17',    'langchainjs'),
    ('run-llama',    'llama_index'),
    ('modelcontextprotocol', 'python-sdk'),
    ('modelcontextprotocol', 'servers'),
    ('anthropics',   'anthropic-sdk-python'),
    ('openai',       'openai-python'),
]

# Security researcher Nitter RSS (no API key needed)
NITTER_INSTANCES = [
    'https://nitter.net',
    'https://nitter.privacydev.net',
]

SECURITY_RESEARCHER_HANDLES = [
    'llm_sec', 'AISecurityResearch', 'promptinjection',
    'greshake', 'simonw', 'karpathy',
]

# HackerNews tags for agent security
HN_QUERIES = [
    'LLM agent attack',
    'AI agent security',
    'prompt injection agent',
    'MCP exploit',
    'AutoGen security',
]


def init_tables():
    conn = get_db()
    try:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS agentic_risks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                risk_type TEXT,
                agent_framework TEXT,
                attack_vector TEXT,
                description TEXT,
                severity TEXT DEFAULT 'HIGH',
                novelty_score REAL DEFAULT 5.0,
                exploitation_status TEXT DEFAULT 'unknown',
                source_url TEXT,
                source_type TEXT,
                affected_frameworks TEXT,
                ai_summary TEXT,
                mitigation TEXT,
                prediction_fed INTEGER DEFAULT 0,
                content_hash TEXT UNIQUE,
                reported_at TEXT DEFAULT (datetime('now')),
                status TEXT DEFAULT 'new',
                notified INTEGER DEFAULT 0,
                false_positive INTEGER DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_ar_severity
                ON agentic_risks(severity);
            CREATE INDEX IF NOT EXISTS idx_ar_type
                ON agentic_risks(risk_type);
            CREATE INDEX IF NOT EXISTS idx_ar_reported
                ON agentic_risks(reported_at);
            CREATE INDEX IF NOT EXISTS idx_ar_hash
                ON agentic_risks(content_hash);
            CREATE INDEX IF NOT EXISTS idx_ar_prediction
                ON agentic_risks(prediction_fed);
        """)
        conn.commit()
        logger.info('[AgenticRisk] Tables initialized')
    except Exception as e:
        logger.error(f'[AgenticRisk] Table init error: {e}')
    finally:
        conn.close()


# ── Advanced Source Scrapers ──────────────────────────────────────────

def scrape_hackernews_algolia() -> List[Dict]:
    """
    Query HackerNews via Algolia API — completely free, no key needed.
    Searches stories and comments for agentic AI security content.
    """
    _rate_limit('hn_algolia', 2.0)
    results = []
    try:
        for query in HN_QUERIES:
            r = requests.get(
                'https://hn.algolia.com/api/v1/search',
                params={
                    'query': query,
                    'tags':  'story',
                    'hitsPerPage': 10,
                    'numericFilters': f'created_at_i>{int(time.time()) - 2592000}'
                },
                timeout=15
            )
            if r.status_code == 200:
                for hit in r.json().get('hits', []):
                    title = hit.get('title', '')
                    url   = hit.get('url', f"https://news.ycombinator.com/item?id={hit.get('objectID')}")
                    if any(kw.lower() in title.lower() for kw in AGENT_KEYWORDS[:10]):
                        results.append({
                            'title':  title,
                            'text':   hit.get('story_text', '')[:1000],
                            'url':    url,
                            'source': 'hackernews',
                            'score':  hit.get('points', 0),
                        })
    except Exception as e:
        logger.debug(f'[AgenticRisk] HN Algolia error: {e}')
    return results


def scrape_agent_framework_issues() -> List[Dict]:
    """
    Monitor GitHub security advisories and issues for agent frameworks.
    """
    from intel_scanner import GITHUB_HEADERS
    results = []
    kw_lower = [k.lower() for k in AGENT_KEYWORDS[:15]]

    for owner, repo in AGENT_FRAMEWORK_REPOS:
        _rate_limit('github', 2.0)
        # Check security advisories
        try:
            r = requests.get(
                f'https://api.github.com/repos/{owner}/{repo}/security-advisories',
                headers=GITHUB_HEADERS,
                timeout=15
            )
            if r.status_code == 200:
                for adv in r.json()[:5]:
                    summary = adv.get('summary', '')
                    desc    = adv.get('description', '')
                    if any(kw in (summary + desc).lower() for kw in kw_lower) or True:
                        results.append({
                            'title':  f'[{owner}/{repo}] {summary}',
                            'text':   desc[:1000],
                            'url':    adv.get('html_url', ''),
                            'source': 'github_advisory',
                            'severity': adv.get('severity', 'medium').upper(),
                        })
        except Exception:
            pass

        # Check recent issues tagged security/vulnerability
        _rate_limit('github', 1.5)
        try:
            r = requests.get(
                f'https://api.github.com/repos/{owner}/{repo}/issues',
                headers=GITHUB_HEADERS,
                params={'labels': 'security', 'state': 'open', 'per_page': 5},
                timeout=15
            )
            if r.status_code == 200:
                for issue in r.json():
                    title = issue.get('title', '')
                    body  = issue.get('body', '') or ''
                    if any(kw in (title + body).lower() for kw in kw_lower):
                        results.append({
                            'title':  f'[{owner}/{repo}] {title}',
                            'text':   body[:800],
                            'url':    issue.get('html_url', ''),
                            'source': 'github_issue',
                        })
        except Exception:
            pass

    return results


def scrape_nitter_researchers() -> List[Dict]:
    """
    Scrape security researcher posts via Nitter RSS (no Twitter API needed).
    Falls back to next Nitter instance if first fails.
    """
    results = []
    kw_lower = [k.lower() for k in AGENT_KEYWORDS[:15]]

    for handle in SECURITY_RESEARCHER_HANDLES:
        fetched = False
        for instance in NITTER_INSTANCES:
            _rate_limit('nitter', 3.0)
            try:
                feed = feedparser.parse(f'{instance}/{handle}/rss')
                if not feed.entries:
                    continue
                for entry in feed.entries[:10]:
                    title   = entry.get('title', '')
                    summary = entry.get('summary', '')
                    combined = (title + summary).lower()
                    if any(kw in combined for kw in kw_lower):
                        results.append({
                            'title':  title[:200],
                            'text':   summary[:500],
                            'url':    entry.get('link', ''),
                            'source': f'nitter_{handle}',
                        })
                fetched = True
                break
            except Exception:
                continue
        if not fetched:
            logger.debug(f'[AgenticRisk] Nitter unavailable for @{handle}')

    return results


def scrape_mastodon_infosec() -> List[Dict]:
    """
    Query InfoSec Exchange Mastodon instance public timeline.
    No API key needed for public timelines.
    """
    _rate_limit('mastodon', 3.0)
    results = []
    kw_lower = [k.lower() for k in AGENT_KEYWORDS[:10]]
    try:
        r = requests.get(
            'https://infosec.exchange/api/v1/timelines/public',
            params={'limit': 40, 'local': 'false'},
            headers={'User-Agent': 'VHunt-CTI/5.0'},
            timeout=15
        )
        if r.status_code == 200:
            for post in r.json():
                content = re.sub(r'<[^>]+>', '', post.get('content', ''))
                if any(kw in content.lower() for kw in kw_lower):
                    account = post.get('account', {})
                    results.append({
                        'title':  content[:150],
                        'text':   content[:500],
                        'url':    post.get('url', ''),
                        'source': 'mastodon_infosec',
                        'author': account.get('username', ''),
                    })
    except Exception as e:
        logger.debug(f'[AgenticRisk] Mastodon error: {e}')
    return results


def scrape_defcon_blackhat() -> List[Dict]:
    """Scrape DEF CON and Black Hat talk archives for agent security content."""
    _rate_limit('confarchive', 3.0)
    results = []
    feeds = [
        ('https://www.blackhat.com/rss/us-briefings.xml', 'blackhat'),
        ('https://defcon.org/rss/speakers.xml',           'defcon'),
    ]
    kw_lower = [k.lower() for k in AGENT_KEYWORDS[:15]]
    for feed_url, source in feeds:
        try:
            feed = feedparser.parse(feed_url)
            for entry in feed.entries[:20]:
                title   = entry.get('title', '')
                summary = entry.get('summary', '')
                if any(kw in (title + summary).lower() for kw in kw_lower):
                    results.append({
                        'title':  title,
                        'text':   summary[:1000],
                        'url':    entry.get('link', ''),
                        'source': source,
                    })
        except Exception as e:
            logger.debug(f'[AgenticRisk] {source} error: {e}')
    return results


def scrape_security_researcher_blogs() -> List[Dict]:
    """Scrape known AI security researcher blogs."""
    _rate_limit('researcher_blogs', 2.0)
    results = []
    kw_lower = [k.lower() for k in AGENT_KEYWORDS[:15]]
    blogs = [
        ('https://simonwillison.net/atom/entries/', 'simonwillison'),
        ('https://www.philschmid.de/rss.xml',        'philschmid'),
        ('https://lilianweng.github.io/lil-log/feed.xml', 'lilianweng'),
        ('https://sebastianraschka.com/rss_feed.xml', 'raschka'),
        ('https://blog.langchain.dev/rss/',           'langchain_blog'),
        ('https://www.latent.space/feed',             'latentspace'),
        ('https://hamel.dev/feed.xml',                'hamel'),
    ]
    for feed_url, source in blogs:
        try:
            _rate_limit(f'blog_{source}', 2.0)
            feed = feedparser.parse(feed_url)
            for entry in feed.entries[:10]:
                title   = entry.get('title', '')
                summary = entry.get('summary', '')
                if any(kw in (title + summary).lower() for kw in kw_lower):
                    results.append({
                        'title':  title,
                        'text':   summary[:1500],
                        'url':    entry.get('link', ''),
                        'source': source,
                    })
        except Exception as e:
            logger.debug(f'[AgenticRisk] Blog error {source}: {e}')
    return results


# ── Processing ────────────────────────────────────────────────────────

def _classify_risk_type(title: str, text: str) -> str:
    combined = (title + ' ' + text).lower()
    for risk_type in AGENT_RISK_TYPES:
        words = risk_type.replace('_', ' ').split()
        if sum(1 for w in words if w in combined) >= 1:
            return risk_type
    return 'other'


def _extract_frameworks(title: str, text: str) -> List[str]:
    combined = (title + ' ' + text).lower()
    frameworks = []
    fw_map = {
        'langchain':  'LangChain',
        'autogen':    'AutoGen',
        'crewai':     'CrewAI',
        'autogpt':    'AutoGPT',
        'babyagi':    'BabyAGI',
        'llama_index': 'LlamaIndex',
        'llama-index': 'LlamaIndex',
        'agentgpt':   'AgentGPT',
        'superagi':   'SuperAGI',
        'openagents': 'OpenAgents',
        'mcp':        'MCP (Model Context Protocol)',
        'claude desktop': 'Claude Desktop',
    }
    for key, name in fw_map.items():
        if key in combined:
            frameworks.append(name)
    return frameworks or ['unknown']


def _already_stored(conn, chash: str) -> bool:
    return conn.execute(
        'SELECT id FROM agentic_risks WHERE content_hash=?', (chash,)
    ).fetchone() is not None


def _process_and_store(raw: Dict) -> bool:
    """Score, enrich, store, and feed prediction engine."""
    title  = raw.get('title', '')
    text   = raw.get('text', '')
    chash  = content_hash(title + text)

    conn = get_db()
    try:
        if _already_stored(conn, chash):
            return False

        score      = ai_score_finding(title, text, context='agentic AI security risk')
        risk_type  = _classify_risk_type(title, text)
        frameworks = _extract_frameworks(title, text)
        severity   = score.get('severity', 'HIGH')

        conn.execute("""
            INSERT INTO agentic_risks
            (title, risk_type, agent_framework, attack_vector,
             description, severity, novelty_score, exploitation_status,
             source_url, source_type, affected_frameworks,
             ai_summary, mitigation, content_hash, reported_at, status)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,datetime('now'),'new')
        """, (
            title[:500],
            risk_type,
            frameworks[0] if frameworks else 'unknown',
            score.get('attack_vector', 'unknown'),
            text[:2000],
            severity,
            float(score.get('novelty_score', 5)),
            score.get('exploitation_status', 'unknown'),
            raw.get('url', '')[:500],
            raw.get('source', ''),
            json.dumps(frameworks),
            score.get('summary', '')[:500],
            score.get('mitigation', '')[:300],
            chash,
        ))
        conn.commit()

        # Feed prediction engine for HIGH/CRITICAL findings
        if severity in ('CRITICAL', 'HIGH'):
            _do_feed_prediction(title, risk_type, frameworks, severity,
                                score, raw.get('url', ''))
            _fire_alert(title, frameworks, severity, raw.get('url', ''))

        return True
    except Exception as e:
        logger.error(f'[AgenticRisk] Store error: {e}')
        return False
    finally:
        conn.close()


def _do_feed_prediction(title: str, risk_type: str,
                         frameworks: List[str], severity: str,
                         score: Dict, url: str):
    """Feed confirmed agentic risk to prediction engine."""
    signal = {
        'signal_type':    'agentic_risk_confirmed',
        'title':          title[:200],
        'risk_type':      risk_type,
        'frameworks':     frameworks,
        'severity':       severity,
        'novelty_score':  score.get('novelty_score', 5),
        'exploitation':   score.get('exploitation_status', 'unknown'),
        'source_url':     url,
        'timestamp':      datetime.now().isoformat(),
    }
    # Mark as fed in DB
    conn = get_db()
    try:
        conn.execute("""
            UPDATE agentic_risks SET prediction_fed=1
            WHERE content_hash=(
                SELECT content_hash FROM agentic_risks
                WHERE title=? ORDER BY reported_at DESC LIMIT 1
            )
        """, (title[:500],))
        conn.commit()
    finally:
        conn.close()

    feed_prediction_engine('agentic_risk', signal)


def _fire_alert(title: str, frameworks: List[str],
                severity: str, url: str):
    fw_str = ', '.join(frameworks[:3])
    msg = (
        f'🤖 *AGENTIC AI RISK DETECTED*\n\n'
        f'Title: `{title[:120]}`\n'
        f'Severity: *{severity}*\n'
        f'Frameworks: `{fw_str}`\n'
        f'Source: {url[:100]}\n\n'
        f'_Fed to Prediction Engine · VHunt → AI Threats_'
    )
    threading.Thread(target=send_alert, args=(msg,), daemon=True).start()


# ── Main Orchestrator ─────────────────────────────────────────────────

def run_scan() -> Dict:
    logger.info('[AgenticRisk] Starting full scan...')
    summary = {
        'scanned_at': datetime.now().isoformat(),
        'new_risks': 0, 'prediction_fed': 0, 'sources': {}
    }

    all_sources = [
        ('ArXiv',            lambda: scrape_arxiv(AGENT_KEYWORDS, 14)),
        ('HackerNews',       scrape_hackernews_algolia),
        ('GitHubFrameworks', scrape_agent_framework_issues),
        ('Nitter',           scrape_nitter_researchers),
        ('Mastodon',         scrape_mastodon_infosec),
        ('ResearcherBlogs',  scrape_security_researcher_blogs),
        ('DefconBlackhat',   scrape_defcon_blackhat),
        ('MitreAtlas',       lambda: scrape_mitre_atlas(AGENT_KEYWORDS)),
        ('AIIncidentDB',     lambda: scrape_ai_incident_db(AGENT_KEYWORDS)),
        ('IntelX',           lambda: _scan_intelx()),
    ]

    for name, fn in all_sources:
        try:
            raw_results = fn()
            count = 0
            for raw in raw_results:
                if _process_and_store(raw):
                    count += 1
            summary['sources'][name] = count
            summary['new_risks'] += count
        except Exception as e:
            logger.error(f'[AgenticRisk] {name} error: {e}')
            summary['sources'][name] = 0

    # Count prediction engine feeds
    conn = get_db()
    try:
        summary['prediction_fed'] = conn.execute(
            'SELECT COUNT(*) FROM agentic_risks WHERE prediction_fed=1'
        ).fetchone()[0]
    finally:
        conn.close()

    logger.info(f'[AgenticRisk] Done — {summary["new_risks"]} new, '
                f'{summary["prediction_fed"]} fed to prediction engine')
    return summary


def _scan_intelx() -> List[Dict]:
    results = []
    for q in ['AI agent exploit', 'agent hijacking LLM', 'MCP server attack']:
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
        total       = conn.execute('SELECT COUNT(*) FROM agentic_risks').fetchone()[0]
        new         = conn.execute("SELECT COUNT(*) FROM agentic_risks WHERE status='new'").fetchone()[0]
        critical    = conn.execute("SELECT COUNT(*) FROM agentic_risks WHERE severity='CRITICAL'").fetchone()[0]
        high        = conn.execute("SELECT COUNT(*) FROM agentic_risks WHERE severity='HIGH'").fetchone()[0]
        today       = conn.execute("SELECT COUNT(*) FROM agentic_risks WHERE reported_at > date('now')").fetchone()[0]
        pred_fed    = conn.execute('SELECT COUNT(*) FROM agentic_risks WHERE prediction_fed=1').fetchone()[0]
        active      = conn.execute("SELECT COUNT(*) FROM agentic_risks WHERE exploitation_status='active'").fetchone()[0]
        by_type     = conn.execute("""
            SELECT risk_type, COUNT(*) as cnt FROM agentic_risks
            GROUP BY risk_type ORDER BY cnt DESC LIMIT 10
        """).fetchall()
        by_fw = conn.execute("""
            SELECT agent_framework, COUNT(*) as cnt FROM agentic_risks
            GROUP BY agent_framework ORDER BY cnt DESC LIMIT 10
        """).fetchall()
        return {
            'total': total, 'new': new, 'critical': critical,
            'high': high, 'today': today,
            'prediction_fed': pred_fed,
            'active_exploitation': active,
            'by_type': [dict(r) for r in by_type],
            'by_framework': [dict(r) for r in by_fw],
        }
    finally:
        conn.close()


def get_risks(severity: str = None, risk_type: str = None,
              prediction_fed: bool = None,
              limit: int = 200) -> List[Dict]:
    conn = get_db()
    try:
        q = 'SELECT * FROM agentic_risks WHERE false_positive=0'
        params = []
        if severity:
            q += ' AND severity=?'; params.append(severity)
        if risk_type:
            q += ' AND risk_type=?'; params.append(risk_type)
        if prediction_fed is not None:
            q += ' AND prediction_fed=?'
            params.append(1 if prediction_fed else 0)
        q += ' ORDER BY novelty_score DESC, reported_at DESC LIMIT ?'
        params.append(limit)
        rows = conn.execute(q, params).fetchall()
        results = []
        for r in rows:
            d = dict(r)
            try:
                d['affected_frameworks'] = json.loads(
                    d.get('affected_frameworks', '[]')
                )
            except Exception:
                d['affected_frameworks'] = []
            results.append(d)
        return results
    finally:
        conn.close()


def update_status(risk_id: int, status: str) -> bool:
    conn = get_db()
    try:
        conn.execute('UPDATE agentic_risks SET status=? WHERE id=?',
                     (status, risk_id))
        conn.commit()
        return True
    except Exception:
        return False
    finally:
        conn.close()
