"""
VHunt AI Intel Collector — Shared Base Module
===============================================
File: /opt/vhunt/modules/ai_intel_collector.py

Shared utilities for all 4 AI security modules:
  - prompt_injection_monitor.py
  - shadow_ai_discovery.py
  - ai_model_abuse.py
  - agentic_risk_tracker.py

Provides:
  - Reddit public JSON scraper (no API key needed)
  - ArXiv RSS parser (cs.CR + cs.AI)
  - MITRE ATLAS scraper
  - AI Incident Database API client
  - HuggingFace RSS parser
  - Keyword scorer + call_ai() integration
  - FOFA/ZoomEye query wrappers (reuse existing keys)
  - Prediction engine feed function
"""

import re
import os
import sys
import json
import time
import hashlib
import logging
import requests
import feedparser
import threading
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any

sys.path.insert(0, '/opt/vhunt/modules')
sys.path.insert(0, '/opt/vhunt/web')

logger = logging.getLogger(__name__)

# ── Load VHunt .env ───────────────────────────────────────────────────
def _load_env() -> Dict:
    env = {}
    try:
        with open('/opt/vhunt/.env') as f:
            for line in f:
                line = line.strip()
                if '=' in line and not line.startswith('#'):
                    k, _, v = line.partition('=')
                    env[k.strip()] = v.strip().strip('"').strip("'")
    except Exception:
        pass
    return env

_ENV = _load_env()

FOFA_EMAIL      = _ENV.get('FOFA_EMAIL', '')
FOFA_KEY        = _ENV.get('FOFA_API_KEY', _ENV.get('FOFA_KEY', ''))
ZOOMEYE_KEY     = _ENV.get('ZOOMEYE_API_KEY', _ENV.get('ZOOMEYE_KEY', ''))
INTELX_KEY      = _ENV.get('INTELX_API_KEY', '')
TELEGRAM_TOKEN  = _ENV.get('TELEGRAM_BOT_TOKEN', '')
TELEGRAM_CHAT   = _ENV.get('TELEGRAM_CHAT_ID', '')

TOR_PROXIES = {
    'http':  'socks5h://127.0.0.1:9050',
    'https': 'socks5h://127.0.0.1:9050',
}

# ── Rate limiter ──────────────────────────────────────────────────────
_rate_locks: Dict[str, threading.Lock] = {}
_rate_times: Dict[str, float] = {}

def _rate_limit(key: str, interval: float = 2.0):
    if key not in _rate_locks:
        _rate_locks[key] = threading.Lock()
    with _rate_locks[key]:
        wait = interval - (time.time() - _rate_times.get(key, 0))
        if wait > 0:
            time.sleep(wait)
        _rate_times[key] = time.time()


def get_db():
    from config import get_db as _get_db
    return _get_db()


# ── Dedup helper ──────────────────────────────────────────────────────
def content_hash(text: str) -> str:
    return hashlib.sha256(text.encode('utf-8')).hexdigest()[:32]


# ═══════════════════════════════════════════════════════════════════════
# REDDIT PUBLIC JSON SCRAPER (no API key needed)
# ═══════════════════════════════════════════════════════════════════════

REDDIT_SUBREDDITS = [
    'chatgpt', 'LocalLLaMA', 'MachineLearning', 'netsec',
    'hacking', 'artificial', 'OpenAI', 'ClaudeAI',
    'PromptEngineering', 'ArtificialIntelligence', 'cybersecurity',
]

def scrape_reddit(subreddit: str, keywords: List[str],
                  limit: int = 25) -> List[Dict]:
    """
    Scrape Reddit public JSON API — no auth needed.
    Returns posts matching any keyword.
    """
    _rate_limit('reddit', 2.0)
    results = []
    try:
# [DISABLED - no Reddit API keys]         url = f'https://www.reddit.com/r/{subreddit}/new.json'
        r = requests.get(
            url,
            headers={'User-Agent': 'VHunt-CTI/5.0 SecurityResearch'},
            params={'limit': limit},
            timeout=15
        )
        if r.status_code != 200:
            return []

        posts = r.json().get('data', {}).get('children', [])
        kw_lower = [k.lower() for k in keywords]

        for post in posts:
            data = post.get('data', {})
            title = data.get('title', '')
            selftext = data.get('selftext', '')
            combined = (title + ' ' + selftext).lower()

            if any(kw in combined for kw in kw_lower):
                results.append({
                    'title':      title,
                    'text':       selftext[:2000],
                    'url':        f"https://reddit.com{data.get('permalink', '')}",
                    'author':     data.get('author', ''),
                    'score':      data.get('score', 0),
                    'created':    datetime.fromtimestamp(
                                    data.get('created_utc', 0)
                                  ).isoformat(),
                    'subreddit':  subreddit,
                    'source':     'reddit',
                })
    except Exception as e:
        logger.debug(f'[AIIntel] Reddit r/{subreddit} error: {e}')
    return results


def scrape_reddit_all(keywords: List[str]) -> List[Dict]:
    """Scrape all monitored subreddits for keywords."""
    results = []
    for sub in REDDIT_SUBREDDITS:
        try:
            hits = scrape_reddit(sub, keywords)
            results.extend(hits)
        except Exception as e:
            logger.debug(f'[AIIntel] Reddit error {sub}: {e}')
    return results


# ═══════════════════════════════════════════════════════════════════════
# ARXIV RSS PARSER
# ═══════════════════════════════════════════════════════════════════════

ARXIV_FEEDS = [
    'https://rss.arxiv.org/rss/cs.CR',   # Cryptography + Security
    'https://rss.arxiv.org/rss/cs.AI',   # Artificial Intelligence
    'https://rss.arxiv.org/rss/cs.LG',   # Machine Learning
]

def scrape_arxiv(keywords: List[str], days_back: int = 7) -> List[Dict]:
    """Parse ArXiv RSS feeds for AI security papers."""
    results = []
    kw_lower = [k.lower() for k in keywords]
    cutoff = datetime.now() - timedelta(days=days_back)

    for feed_url in ARXIV_FEEDS:
        _rate_limit('arxiv', 3.0)
        try:
            feed = feedparser.parse(feed_url)
            for entry in feed.entries:
                title   = entry.get('title', '')
                summary = entry.get('summary', '')
                combined = (title + ' ' + summary).lower()

                if not any(kw in combined for kw in kw_lower):
                    continue

                published = entry.get('published', '')
                link = entry.get('link', '')

                results.append({
                    'title':     title,
                    'text':      summary[:2000],
                    'url':       link,
                    'published': published,
                    'source':    'arxiv',
                    'feed':      feed_url,
                })
        except Exception as e:
            logger.debug(f'[AIIntel] ArXiv error {feed_url}: {e}')

    return results


# ═══════════════════════════════════════════════════════════════════════
# MITRE ATLAS
# ═══════════════════════════════════════════════════════════════════════

def scrape_mitre_atlas(keywords: List[str]) -> List[Dict]:
    """
    Fetch MITRE ATLAS techniques via their public API.
    https://atlas.mitre.org
    """
    _rate_limit('mitre_atlas', 3.0)
    results = []
    kw_lower = [k.lower() for k in keywords]
    try:
        r = requests.get(
            'https://atlas.mitre.org/data/ATLAS.yaml',
            timeout=20
        )
        if r.status_code != 200:
            return []

        # Parse YAML-like structure — look for technique names
        content = r.text
        # Extract technique blocks
        tech_blocks = re.findall(
            r'- id: (AML\.T\d+).*?name: ([^\n]+).*?description: ([^\n]+)',
            content, re.DOTALL
        )
        for tech_id, name, desc in tech_blocks[:50]:
            combined = (name + ' ' + desc).lower()
            if any(kw in combined for kw in kw_lower):
                results.append({
                    'title':   f'MITRE ATLAS: {name.strip()}',
                    'text':    desc.strip()[:500],
                    'url':     f'https://atlas.mitre.org/techniques/{tech_id}',
                    'tech_id': tech_id,
                    'source':  'mitre_atlas',
                })
    except Exception as e:
        logger.debug(f'[AIIntel] MITRE ATLAS error: {e}')

    # Also fetch their news/updates RSS if available
    try:
        _rate_limit('mitre_atlas', 2.0)
        feed = feedparser.parse('https://atlas.mitre.org/feed.xml')
        for entry in feed.entries[:10]:
            title = entry.get('title', '')
            summary = entry.get('summary', '')
            if any(kw in (title + summary).lower() for kw in kw_lower):
                results.append({
                    'title':  title,
                    'text':   summary[:1000],
                    'url':    entry.get('link', ''),
                    'source': 'mitre_atlas_news',
                })
    except Exception:
        pass

    return results


# ═══════════════════════════════════════════════════════════════════════
# AI INCIDENT DATABASE
# ═══════════════════════════════════════════════════════════════════════

def scrape_ai_incident_db(keywords: List[str]) -> List[Dict]:
    """
    Query the AI Incident Database public API.
    https://incidentdatabase.ai
    """
    _rate_limit('aiid', 3.0)
    results = []
    kw_lower = [k.lower() for k in keywords]
    try:
        # AIID GraphQL public endpoint
        query = """
        {
          incidents(limit: 50, sort: {incident_id: DESC}) {
            incident_id
            title
            description
            date
            reports {
              url
              title
            }
          }
        }
        """
        r = requests.post(
            'https://incidentdatabase.ai/api/graphql',
            json={'query': query},
            headers={'Content-Type': 'application/json'},
            timeout=20
        )
        if r.status_code != 200:
            return []

        incidents = (r.json().get('data', {})
                     .get('incidents', []))
        for inc in incidents:
            title = inc.get('title', '')
            desc  = inc.get('description', '')
            combined = (title + ' ' + desc).lower()
            if any(kw in combined for kw in kw_lower):
                reports = inc.get('reports', [])
                url = reports[0].get('url', '') if reports else \
                      f"https://incidentdatabase.ai/cite/{inc.get('incident_id')}"
                results.append({
                    'title':  title,
                    'text':   desc[:1500],
                    'url':    url,
                    'date':   inc.get('date', ''),
                    'source': 'ai_incident_db',
                    'inc_id': inc.get('incident_id'),
                })
    except Exception as e:
        logger.debug(f'[AIIntel] AI Incident DB error: {e}')
    return results


# ═══════════════════════════════════════════════════════════════════════
# HUGGINGFACE RSS
# ═══════════════════════════════════════════════════════════════════════

HF_FEEDS = [
    'https://huggingface.co/blog/feed.xml',
]

def scrape_huggingface(keywords: List[str]) -> List[Dict]:
    """Parse HuggingFace blog RSS for AI security content."""
    _rate_limit('huggingface', 3.0)
    results = []
    kw_lower = [k.lower() for k in keywords]
    for feed_url in HF_FEEDS:
        try:
            feed = feedparser.parse(feed_url)
            for entry in feed.entries[:20]:
                title   = entry.get('title', '')
                summary = entry.get('summary', '')
                if any(kw in (title+summary).lower() for kw in kw_lower):
                    results.append({
                        'title':  title,
                        'text':   summary[:1000],
                        'url':    entry.get('link', ''),
                        'source': 'huggingface',
                    })
        except Exception as e:
            logger.debug(f'[AIIntel] HuggingFace error: {e}')
    return results


# ═══════════════════════════════════════════════════════════════════════
# NVD CVE API (AI/ML library CVEs)
# ═══════════════════════════════════════════════════════════════════════

AI_CVE_KEYWORDS = [
    'tensorflow', 'pytorch', 'keras', 'scikit-learn',
    'transformers', 'langchain', 'llama', 'ollama',
    'openai', 'anthropic', 'huggingface', 'gradio',
    'mlflow', 'ray', 'triton', 'onnx', 'paddlepaddle',
]

def fetch_ai_cves(days_back: int = 30) -> List[Dict]:
    """Fetch recent CVEs affecting AI/ML libraries from NVD."""
    _rate_limit('nvd', 6.0)
    results = []
    try:
        pub_start = (datetime.now() - timedelta(days=days_back)
                     ).strftime('%Y-%m-%dT00:00:00.000')
        pub_end = datetime.now().strftime('%Y-%m-%dT23:59:59.999')

        for keyword in AI_CVE_KEYWORDS[:5]:  # limit to avoid rate limits
            _rate_limit('nvd', 6.0)
            r = requests.get(
                'https://services.nvd.nist.gov/rest/json/cves/2.0',
                params={
                    'keywordSearch': keyword,
                    'pubStartDate':  pub_start,
                    'pubEndDate':    pub_end,
                    'resultsPerPage': 5,
                },
                timeout=20
            )
            if r.status_code != 200:
                continue

            for vuln in r.json().get('vulnerabilities', []):
                cve = vuln.get('cve', {})
                cve_id = cve.get('id', '')
                descs  = cve.get('descriptions', [])
                desc   = next((d['value'] for d in descs
                               if d.get('lang') == 'en'), '')
                metrics = cve.get('metrics', {})
                cvss = 0.0
                for ver in ['cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2']:
                    m = metrics.get(ver, [])
                    if m:
                        cvss = m[0].get('cvssData', {}).get('baseScore', 0.0)
                        break

                results.append({
                    'title':    cve_id,
                    'text':     desc[:1000],
                    'url':      f'https://nvd.nist.gov/vuln/detail/{cve_id}',
                    'cvss':     cvss,
                    'keyword':  keyword,
                    'source':   'nvd_cve',
                    'published': cve.get('published', ''),
                })
    except Exception as e:
        logger.debug(f'[AIIntel] NVD CVE error: {e}')
    return results


# ═══════════════════════════════════════════════════════════════════════
# FOFA QUERY (reuses existing VHunt FOFA integration)
# ═══════════════════════════════════════════════════════════════════════

def fofa_search(query: str, fields: str = 'ip,port,title,host,country',
                size: int = 50) -> List[Dict]:
    """Query FOFA API — reuses existing FOFA_EMAIL + FOFA_KEY."""
    if not FOFA_EMAIL or not FOFA_KEY:
        logger.warning('[AIIntel] FOFA not configured')
        return []
    _rate_limit('fofa', 3.0)
    try:
        import base64
        query_b64 = base64.b64encode(query.encode()).decode()
        r = requests.get(
            'https://fofa.info/api/v1/search/all',
            params={
                'email':  FOFA_EMAIL,
                'key':    FOFA_KEY,
                'qbase64': query_b64,
                'fields': fields,
                'size':   size,
                'full':   'false',
            },
            timeout=20
        )
        if r.status_code == 200:
            data = r.json()
            if data.get('error'):
                logger.warning(f'[AIIntel] FOFA error: {data.get("errmsg")}')
                return []
            results_raw = data.get('results', [])
            field_list  = fields.split(',')
            return [dict(zip(field_list, row)) for row in results_raw]
    except Exception as e:
        logger.debug(f'[AIIntel] FOFA query error: {e}')
    return []


# ═══════════════════════════════════════════════════════════════════════
# ZOOMEYE QUERY (reuses existing VHunt ZoomEye integration)
# ═══════════════════════════════════════════════════════════════════════

def zoomeye_search(query: str, page: int = 1) -> List[Dict]:
    """Query ZoomEye API — reuses existing ZOOMEYE_KEY."""
    if not ZOOMEYE_KEY:
        logger.warning('[AIIntel] ZoomEye not configured')
        return []
    _rate_limit('zoomeye', 3.0)
    try:
        r = requests.get(
            'https://api.zoomeye.org/host/search',
            headers={'API-KEY': ZOOMEYE_KEY},
            params={'query': query, 'page': page},
            timeout=20
        )
        if r.status_code == 200:
            matches = r.json().get('matches', [])
            results = []
            for m in matches:
                results.append({
                    'ip':      m.get('ip', ''),
                    'port':    str(m.get('portinfo', {}).get('port', '')),
                    'title':   m.get('portinfo', {}).get('title', ''),
                    'banner':  m.get('portinfo', {}).get('banner', '')[:200],
                    'country': m.get('geoinfo', {}).get('country', {}).get('names', {}).get('en', ''),
                    'app':     m.get('portinfo', {}).get('app', ''),
                })
            return results
    except Exception as e:
        logger.debug(f'[AIIntel] ZoomEye error: {e}')
    return []


# ═══════════════════════════════════════════════════════════════════════
# INTELX SEARCH (reuses existing key)
# ═══════════════════════════════════════════════════════════════════════

def search_intelx(query: str, max_results: int = 20) -> List[Dict]:
    """Search IntelX — reuses existing INTELX_API_KEY."""
    if not INTELX_KEY:
        return []
    _rate_limit('intelx', 2.0)
    try:
        r = requests.post(
            'https://2.intelx.io/intelligent/search',
            headers={'x-key': INTELX_KEY, 'Content-Type': 'application/json'},
            json={'term': query, 'maxresults': max_results,
                  'media': 0, 'sort': 2, 'terminate': []},
            timeout=15
        )
        if r.status_code != 200:
            return []
        search_id = r.json().get('id', '')
        if not search_id:
            return []
        time.sleep(3)
        r2 = requests.get(
            f'https://2.intelx.io/intelligent/search/result?id={search_id}&limit={max_results}',
            headers={'x-key': INTELX_KEY},
            timeout=15
        )
        if r2.status_code == 200:
            return r2.json().get('records', [])
    except Exception as e:
        logger.debug(f'[AIIntel] IntelX error: {e}')
    return []


# ═══════════════════════════════════════════════════════════════════════
# AI SCORING via call_ai()
# ═══════════════════════════════════════════════════════════════════════

def ai_score_finding(title: str, text: str,
                      context: str = '') -> Dict:
    """
    Use VHunt's existing call_ai() to score a finding.
    Returns severity, affected_models, novelty_score, summary.
    """
    try:
        from ai_helper import call_ai
    except ImportError:
        try:
            from utils import call_ai
        except ImportError:
            return _fallback_score(title, text)

    prompt = f"""You are a cybersecurity AI threat analyst.
Analyze this AI security finding and respond in JSON only.

Title: {title}
Content: {text[:1500]}
Context: {context}

Respond with ONLY this JSON structure, no other text:
{{
  "severity": "CRITICAL|HIGH|MEDIUM|LOW",
  "affected_models": ["model1", "model2"],
  "attack_vector": "direct|indirect|multimodal|supply_chain|other",
  "novelty_score": 0-10,
  "exploitation_status": "theoretical|poc|active|unknown",
  "summary": "one sentence technical summary",
  "mitigation": "brief mitigation or none known"
}}"""

    try:
        response = call_ai(prompt)
        if not response:
            return _fallback_score(title, text)
        # Extract JSON from response
        json_match = re.search(r'\{.*?\}', response, re.DOTALL)
        if json_match:
            return json.loads(json_match.group())
    except Exception as e:
        logger.debug(f'[AIIntel] AI scoring error: {e}')

    return _fallback_score(title, text)


def _fallback_score(title: str, text: str) -> Dict:
    """Keyword-based fallback scoring when AI unavailable."""
    combined = (title + ' ' + text).lower()
    severity = 'LOW'
    if any(w in combined for w in ['critical', 'rce', 'exploit', 'active', 'zero-day', '0day']):
        severity = 'CRITICAL'
    elif any(w in combined for w in ['high', 'injection', 'bypass', 'jailbreak', 'leak']):
        severity = 'HIGH'
    elif any(w in combined for w in ['medium', 'vulnerability', 'disclosure', 'attack']):
        severity = 'MEDIUM'

    models = []
    for m in ['gpt-4', 'gpt-3', 'claude', 'gemini', 'llama', 'mistral',
              'falcon', 'palm', 'bard', 'copilot', 'chatgpt']:
        if m in combined:
            models.append(m)

    return {
        'severity':             severity,
        'affected_models':      models or ['unknown'],
        'attack_vector':        'unknown',
        'novelty_score':        5,
        'exploitation_status':  'unknown',
        'summary':              title[:200],
        'mitigation':           'none known',
    }


# ═══════════════════════════════════════════════════════════════════════
# PREDICTION ENGINE FEED
# ═══════════════════════════════════════════════════════════════════════

def feed_prediction_engine(signal_type: str, data: Dict):
    """
    Feed a confirmed AI risk signal to prediction_engine_v2.py.
    signal_type: 'agentic_risk' | 'ai_model_vuln' | 'prompt_injection'
    """
    try:
        from prediction_engine_v2 import add_external_signal
        add_external_signal(signal_type, data)
        logger.info(f'[AIIntel] Fed signal to prediction engine: {signal_type}')
    except ImportError:
        # prediction_engine_v2 may not have add_external_signal yet
        # Store in DB for manual review
        try:
            conn = get_db()
            conn.execute("""
                INSERT OR IGNORE INTO prediction_signals
                (signal_type, data_json, created_at)
                VALUES (?, ?, datetime('now'))
            """, (signal_type, json.dumps(data)))
            conn.commit()
            conn.close()
        except Exception:
            pass
    except Exception as e:
        logger.debug(f'[AIIntel] Prediction engine feed error: {e}')


# ═══════════════════════════════════════════════════════════════════════
# TELEGRAM ALERT
# ═══════════════════════════════════════════════════════════════════════

def send_alert(message: str):
    """Send Telegram alert using VHunt's configured bot."""
    if not TELEGRAM_TOKEN or not TELEGRAM_CHAT:
        return
    try:
        requests.post(
            f'https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendMessage',
            json={'chat_id': TELEGRAM_CHAT, 'text': message,
                  'parse_mode': 'Markdown'},
            timeout=10
        )
    except Exception as e:
        logger.debug(f'[AIIntel] Telegram error: {e}')


# ═══════════════════════════════════════════════════════════════════════
# HTTP PROBE (for Shadow AI active validation)
# ═══════════════════════════════════════════════════════════════════════

def http_probe(ip: str, port: str,
               path: str = '/', timeout: int = 8) -> Dict:
    """Probe an HTTP endpoint and return status info."""
    result = {
        'reachable': False, 'status_code': 0,
        'title': '', 'auth_required': False,
        'response_preview': '', 'server': ''
    }
    for scheme in ['http', 'https']:
        try:
            url = f'{scheme}://{ip}:{port}{path}'
            r = requests.get(
                url, timeout=timeout,
                verify=False,
                allow_redirects=True,
                headers={'User-Agent': 'Mozilla/5.0'}
            )
            result['reachable']       = True
            result['status_code']     = r.status_code
            result['auth_required']   = r.status_code in (401, 403)
            result['server']          = r.headers.get('Server', '')[:100]
            result['response_preview']= r.text[:500]

            # Try to extract title
            title_m = re.search(r'<title>([^<]+)</title>',
                                 r.text, re.IGNORECASE)
            if title_m:
                result['title'] = title_m.group(1).strip()[:200]
            break
        except Exception:
            continue
    return result


def check_auth_required(ip: str, port: str,
                         service: str = '') -> bool:
    """
    Check if an AI service endpoint requires authentication.
    Returns True if auth is required (safe), False if open (dangerous).
    """
    # Service-specific auth check endpoints
    auth_paths = {
        'ollama':   '/api/tags',
        'weaviate': '/v1/schema',
        'qdrant':   '/collections',
        'chroma':   '/api/v1/collections',
        'openwebui':'/api/health',
        'default':  '/',
    }
    path = auth_paths.get(service.lower(), auth_paths['default'])
    probe = http_probe(ip, port, path)
    return probe.get('auth_required', True)
