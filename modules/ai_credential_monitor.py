"""
VHunt AI Credential Leak Detection
=====================================
File: /opt/vhunt/modules/ai_credential_monitor.py

Monitors for leaked AI service credentials across all sources.
AI keys are now as valuable as AWS keys to attackers.

Monitors:
  - OpenAI API keys        (sk-...)
  - Anthropic API keys     (sk-ant-...)
  - HuggingFace tokens     (hf_...)
  - Google Gemini keys     (AIza...)
  - Mistral API keys
  - Cohere API keys
  - Replicate tokens
  - Stability AI keys
  - Azure OpenAI endpoints
  - AWS Bedrock credentials
  - Together AI keys
  - Groq API keys
  - Perplexity API keys

Sources:
  - GitHub public code search (most leaks happen here)
  - GitLab public repos
  - Gists (common paste for devs)
  - Paste sites via Tor
  - IntelX dark web
  - TruffleHog (800+ detectors)
  - Gitleaks
  - PyPI package source code
  - npm package source code
  - Docker Hub image layers
  - HuggingFace public datasets/models
  - ArXiv paper supplementary code
  - Reddit (people sharing code snippets)
"""

import re
import os
import sys
import json
import time
import base64
import hashlib
import logging
import sqlite3
import threading
import requests
import feedparser
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple

sys.path.insert(0, '/opt/vhunt/modules')
sys.path.insert(0, '/opt/vhunt/web')

logger = logging.getLogger(__name__)

# ── Load env ──────────────────────────────────────────────────────────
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
GITHUB_TOKEN  = _ENV.get('GITHUB_TOKEN', '')
INTELX_KEY    = _ENV.get('INTELX_API_KEY', '')
TELEGRAM_TOKEN = _ENV.get('TELEGRAM_BOT_TOKEN', '')
TELEGRAM_CHAT  = _ENV.get('TELEGRAM_CHAT_ID', '')

GITHUB_HEADERS = {
    'Accept': 'application/vnd.github+json',
    'X-GitHub-Api-Version': '2022-11-28',
}
if GITHUB_TOKEN:
    GITHUB_HEADERS['Authorization'] = f'Bearer {GITHUB_TOKEN}'

TOR_PROXIES = {
    'http':  'socks5h://127.0.0.1:9050',
    'https': 'socks5h://127.0.0.1:9050',
}

# ── Rate limiter ──────────────────────────────────────────────────────
_rl_locks = {}
_rl_times = {}

def _rl(key: str, interval: float = 2.0):
    if key not in _rl_locks:
        _rl_locks[key] = threading.Lock()
    with _rl_locks[key]:
        wait = interval - (time.time() - _rl_times.get(key, 0))
        if wait > 0:
            time.sleep(wait)
        _rl_times[key] = time.time()

# ── Direct DB ─────────────────────────────────────────────────────────
_DB = '/opt/vhunt/data/vhunt.db'

def _get_db():
    conn = sqlite3.connect(_DB)
    conn.row_factory = sqlite3.Row
    return conn

# ── Background validation queue ───────────────────────────────────────
_validation_queue = []
_validation_lock  = threading.Lock()

def _validation_worker():
    """Drain _validation_queue, run passive key validation every 3s."""
    import time as _t
    while True:
        try:
            item = None
            with _validation_lock:
                if _validation_queue:
                    item = _validation_queue.pop(0)
            if item:
                leak_id, cred_type, raw_value = item
                try:
                    validate_and_update(leak_id, cred_type, raw_value)
                    logger.debug(f'[AICredLeak] Validated id={leak_id}')
                except Exception as ve:
                    logger.debug(f'[AICredLeak] Validation error id={leak_id}: {ve}')
                _t.sleep(3)
            else:
                _t.sleep(10)
        except Exception:
            _t.sleep(10)

def init_validation_queue():
    """Start validation worker. Call once at startup."""
    import logging as _lg
    t = threading.Thread(target=_validation_worker, daemon=True, name='ai-cred-validator')
    t.start()
    _lg.getLogger(__name__).info('[AICredLeak] Validation worker started')

# ═══════════════════════════════════════════════════════════════════════
# AI CREDENTIAL PATTERNS — 20 providers
# ═══════════════════════════════════════════════════════════════════════

AI_PATTERNS: Dict[str, Dict] = {
    'openai': {
        'pattern': re.compile(
            r'(?<![a-zA-Z])'           # not preceded by letter (avoids csk-, sk-ant-, sk-or-)
            r'(sk-proj-[a-zA-Z0-9\-_]{40,}'   # new project keys
            r'|sk-[a-zA-Z0-9]{48,})',          # legacy 48+ char keys
            re.X
        ),
        'provider': 'OpenAI',
        'severity': 'CRITICAL',
        'icon': '🤖',
        'validate_url': 'https://api.openai.com/v1/models',
        'validate_header': 'Authorization',
        'validate_prefix': 'Bearer ',
    },
    'anthropic': {
        'pattern': re.compile(r'(sk-ant-[a-zA-Z0-9\-_]{90,})'),
        'provider': 'Anthropic',
        'severity': 'CRITICAL',
        'icon': '🧠',
        'validate_url': 'https://api.anthropic.com/v1/models',
        'validate_header': 'x-api-key',
        'validate_prefix': '',
    },
    'huggingface': {
        'pattern': re.compile(r'(hf_[a-zA-Z0-9]{34,})'),
        'provider': 'HuggingFace',
        'severity': 'HIGH',
        'icon': '🤗',
        'validate_url': 'https://huggingface.co/api/whoami-v2',
        'validate_header': 'Authorization',
        'validate_prefix': 'Bearer ',
    },
    'google_gemini': {
        'pattern': re.compile(r'(AIza[0-9A-Za-z\-_]{35})'),
        'provider': 'Google Gemini/GCP',
        'severity': 'CRITICAL',
        'icon': '♊',
    },
    'mistral': {
        'pattern': re.compile(
            r'(?:mistral[_\-]?(?:api[_\-]?)?key|MISTRAL[_\-]API[_\-]KEY)'
            r'["\s:=]+([a-zA-Z0-9]{32,})',
            re.IGNORECASE
        ),
        'provider': 'Mistral AI',
        'severity': 'HIGH',
        'icon': '🌬️',
    },
    'cohere': {
        'pattern': re.compile(
            r'(?:cohere[_\-]?(?:api[_\-]?)?key|COHERE_API_KEY)'
            r'["\s:=]+([a-zA-Z0-9]{32,})',
            re.IGNORECASE
        ),
        'provider': 'Cohere',
        'severity': 'HIGH',
        'icon': '🔷',
    },
    'replicate': {
        'pattern': re.compile(r'(r8_[a-zA-Z0-9]{37})'),
        'provider': 'Replicate',
        'severity': 'HIGH',
        'icon': '🔁',
    },
    'stability_ai': {
        'pattern': re.compile(r'(sk-[a-zA-Z0-9]{47})(?=.*(?:stability|stable.diffusion))', re.IGNORECASE),
        'provider': 'Stability AI',
        'severity': 'HIGH',
        'icon': '🎨',
    },
    'groq': {
        'pattern': re.compile(r'(gsk_[a-zA-Z0-9]{52})'),
        'provider': 'Groq',
        'severity': 'HIGH',
        'icon': '⚡',
    },
    'together_ai': {
        'pattern': re.compile(
            r'(?:together[_\-]?(?:ai[_\-]?)?(?:api[_\-]?)?key|TOGETHER_API_KEY)'
            r'["\s:=]+([a-zA-Z0-9]{64})',
            re.IGNORECASE
        ),
        'provider': 'Together AI',
        'severity': 'HIGH',
        'icon': '🤝',
    },
    'perplexity': {
        'pattern': re.compile(r'(pplx-[a-zA-Z0-9]{48})'),
        'provider': 'Perplexity AI',
        'severity': 'HIGH',
        'icon': '🔍',
    },
    'azure_openai': {
        'pattern': re.compile(
            r'(?:azure[_\-]openai[_\-](?:api[_\-])?key|AZURE_OPENAI_API_KEY)'
            r'["\s:=]+([a-zA-Z0-9]{32})',
            re.IGNORECASE
        ),
        'provider': 'Azure OpenAI',
        'severity': 'CRITICAL',
        'icon': '☁️',
    },
    'openrouter': {
        'pattern': re.compile(r'(sk-or-v1-[a-zA-Z0-9]{64})'),
        'provider': 'OpenRouter',
        'severity': 'HIGH',
        'icon': '🛣️',
    },
    'voyage_ai': {
        'pattern': re.compile(r'(pa-[a-zA-Z0-9]{40,})'),
        'provider': 'Voyage AI',
        'severity': 'MEDIUM',
        'icon': '🚀',
    },
    'elevenlabs': {
        'pattern': re.compile(r'(?:elevenlabs|eleven.labs)["\s:=]+([a-zA-Z0-9]{32})', re.IGNORECASE),
        'provider': 'ElevenLabs',
        'severity': 'MEDIUM',
        'icon': '🎙️',
    },
    'deepseek': {
        'pattern': re.compile(r'(sk-[a-zA-Z0-9]{32})(?=.*deepseek)', re.IGNORECASE),
        'provider': 'DeepSeek',
        'severity': 'HIGH',
        'icon': '🔬',
    },
    'cerebras': {
        'pattern': re.compile(r'(csk-[a-zA-Z0-9]{32,})'),
        'provider': 'Cerebras',
        'severity': 'HIGH',
        'icon': '🧬',
    },
    'fireworks_ai': {
        'pattern': re.compile(
            r'(?:fireworks[_\-]?(?:ai[_\-]?)?(?:api[_\-]?)?key)'
            r'["\s:=]+([a-zA-Z0-9]{32,})',
            re.IGNORECASE
        ),
        'provider': 'Fireworks AI',
        'severity': 'HIGH',
        'icon': '🎆',
    },
    'aws_bedrock': {
        'pattern': re.compile(r'(AKIA[A-Z0-9]{16})(?=.*(?:bedrock|claude|titan|llama))', re.IGNORECASE),
        'provider': 'AWS Bedrock',
        'severity': 'CRITICAL',
        'icon': '🪨',
    },
    'nvidia_nim': {
        'pattern': re.compile(r'(nvapi-[a-zA-Z0-9\-_]{64,})'),
        'provider': 'NVIDIA NIM',
        'severity': 'HIGH',
        'icon': '🟢',
    },
}

# ── Context patterns to reduce false positives ────────────────────────
AI_CONTEXT = re.compile(
    r'(?:openai|anthropic|hugging.?face|gemini|mistral|cohere|'
    r'replicate|groq|together|perplexity|azure.openai|llm|'
    r'ai.?key|api.?key|model|claude|gpt|llama|bedrock)',
    re.IGNORECASE
)


# ═══════════════════════════════════════════════════════════════════════
# DB INIT
# ═══════════════════════════════════════════════════════════════════════

def init_tables():
    conn = _get_db()
    try:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS ai_credential_leaks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                provider TEXT NOT NULL,
                credential_type TEXT NOT NULL,
                partial_key TEXT,
                full_hash TEXT UNIQUE,
                source_type TEXT,
                source_url TEXT,
                github_repo TEXT,
                github_user TEXT,
                github_file TEXT,
                commit_hash TEXT,
                is_valid INTEGER DEFAULT 0,
                validation_checked INTEGER DEFAULT 0,
                severity TEXT DEFAULT 'HIGH',
                found_at TEXT DEFAULT (datetime('now')),
                status TEXT DEFAULT 'new',
                notified INTEGER DEFAULT 0,
                false_positive INTEGER DEFAULT 0,
                notes TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_aicl_provider
                ON ai_credential_leaks(provider);
            CREATE INDEX IF NOT EXISTS idx_aicl_severity
                ON ai_credential_leaks(severity);
            CREATE INDEX IF NOT EXISTS idx_aicl_hash
                ON ai_credential_leaks(full_hash);
            CREATE INDEX IF NOT EXISTS idx_aicl_found
                ON ai_credential_leaks(found_at);
            CREATE INDEX IF NOT EXISTS idx_aicl_status
                ON ai_credential_leaks(status);
        """)
        conn.commit()
        logger.info('[AICredLeak] Tables initialized')
    except Exception as e:
        logger.error(f'[AICredLeak] Table init error: {e}')
    finally:
        conn.close()


# ═══════════════════════════════════════════════════════════════════════
# PATTERN SCANNER
# ═══════════════════════════════════════════════════════════════════════

def scan_text(text: str, context_hint: str = '') -> List[Dict]:
    """Scan text for all 20 AI credential patterns."""
    findings = []
    seen_hashes = set()
    combined_context = text[:500] + ' ' + context_hint

    for cred_type, spec in AI_PATTERNS.items():
        for match in spec['pattern'].finditer(text):
            value = match.group(1) if match.lastindex else match.group(0)
            value = value.strip()
            if len(value) < 20:
                continue

            # Context check for ambiguous patterns
            if cred_type in ('cohere', 'stability_ai', 'mistral',
                             'together_ai', 'azure_openai', 'fireworks_ai'):
                window_start = max(0, match.start() - 200)
                window_end   = min(len(text), match.end() + 200)
                window = text[window_start:window_end]
                if not AI_CONTEXT.search(window):
                    continue

            full_hash = hashlib.sha256(value.encode()).hexdigest()
            if full_hash in seen_hashes:
                continue
            seen_hashes.add(full_hash)

            # Skip obvious placeholder/example keys
            placeholder_terms = [
                'your', 'example', 'here', 'xxx', 'test', 'dummy',
                'replace', 'insert', 'placeholder', 'changeme', 'fake',
                'sample', 'demo', 'invalid', 'none', 'null', 'todo',
            ]
            if any(t in value.lower() for t in placeholder_terms):
                continue

            # Mask the key for safe display
            partial = value[:8] + '****' + value[-4:] if len(value) > 12 else '****'

            findings.append({
                'credential_type': cred_type,
                'provider':        spec['provider'],
                'raw_value':       value,
                'severity':        spec['severity'],
                'value':           value,
                'partial_key':     partial,
                'full_hash':       full_hash,
                'icon':            spec.get('icon', '🔑'),
            })

    return findings


def _already_stored(conn, full_hash: str) -> bool:
    return conn.execute(
        'SELECT id FROM ai_credential_leaks WHERE full_hash=?',
        (full_hash,)
    ).fetchone() is not None


def _store(conn, data: Dict) -> bool:
    if _already_stored(conn, data['full_hash']):
        return False
    cursor = conn.execute("""
        INSERT INTO ai_credential_leaks
        (provider, credential_type, partial_key, full_hash,
         source_type, source_url, github_repo, github_user,
         github_file, commit_hash, severity, found_at, status)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,datetime('now'),'new')
    """, (
        data['provider'], data['credential_type'], data['partial_key'],
        data['full_hash'], data.get('source_type',''), data.get('source_url',''),
        data.get('github_repo',''), data.get('github_user',''),
        data.get('github_file',''), data.get('commit_hash',''),
        data['severity'],
    ))
    # Queue passive validation for this new record
    leak_id = cursor.lastrowid
    cred_type = data.get('credential_type', '')
    raw_value = data.get('raw_value', '')
    if leak_id and cred_type and raw_value:
        _validation_queue.append((leak_id, cred_type, raw_value))
    return True


# ═══════════════════════════════════════════════════════════════════════
# PASSIVE VALIDATION (check if key is still active — read-only probes)
# ═══════════════════════════════════════════════════════════════════════

def validate_key_passive(credential_type: str, value: str) -> bool:
    """
    Passively check if a key is still valid using minimal read-only API calls.
    Never performs writes or charges to the account.
    Returns True if key appears valid/active.
    """
    spec = AI_PATTERNS.get(credential_type, {})
    validate_url = spec.get('validate_url')
    if not validate_url:
        return False

    header_name   = spec.get('validate_header', 'Authorization')
    header_prefix = spec.get('validate_prefix', 'Bearer ')

    try:
        headers = {header_name: header_prefix + value}
        if credential_type == 'anthropic':
            # GET /v1/models — read-only, doesn't charge, valid key returns 200
            headers['anthropic-version'] = '2023-06-01'
            r = requests.get(
                'https://api.anthropic.com/v1/models',
                headers=headers,
                timeout=10,
            )
        else:
            r = requests.get(validate_url, headers=headers, timeout=10)

        # 200 = valid, 401/403 = invalid/revoked
        return r.status_code == 200
    except Exception:
        return False


def validate_and_update(leak_id: int, credential_type: str, value: str):
    """Run passive validation and update DB."""
    is_valid = validate_key_passive(credential_type, value)
    conn = _get_db()
    try:
        conn.execute("""
            UPDATE ai_credential_leaks
            SET is_valid=?, validation_checked=1,
                severity=?
            WHERE id=?
        """, (
            1 if is_valid else 0,
            'CRITICAL' if is_valid else 'HIGH',
            leak_id
        ))
        conn.commit()
    finally:
        conn.close()
    return is_valid


# ═══════════════════════════════════════════════════════════════════════
# SOURCE 1: GitHub Code Search
# ═══════════════════════════════════════════════════════════════════════

# All queries — rotated 8 at a time per scan (GitHub allows 10/hour with auth)
# Highest-yield queries first (direct key prefix searches find real keys fastest)
GITHUB_QUERIES = [
    # Tier 1: Direct key prefixes — highest signal, unique to each provider
    'sk-ant-api03',                          # Anthropic (CRITICAL)
    'AIzaSy filename:.env',                  # Google Gemini (CRITICAL, 18 found)
    'nvapi- filename:.env',                  # NVIDIA NIM (HIGH, 13 found)
    'gsk_ filename:.env',                    # Groq (HIGH, 6 found)
    'sk-proj- filename:.env',                # OpenAI project keys (CRITICAL)
    'hf_ filename:.env',                     # HuggingFace (HIGH)
    'ANTHROPIC_API_KEY filename:.env',       # Anthropic env files
    'OPENAI_API_KEY filename:.env',          # OpenAI env files
    # Tier 2: Notebook leaks — devs paste keys in Jupyter
    'OPENAI_API_KEY filename:*.ipynb',
    'AIzaSy language:jupyter-notebook',
    'sk-ant-api language:jupyter-notebook',
    'huggingface token language:jupyter-notebook',
    # Tier 3: Config files
    'GEMINI_API_KEY filename:.env',
    'MISTRAL_API_KEY filename:.env',
    'GROQ_API_KEY filename:.env',
    'TOGETHER_API_KEY filename:.env',
    # Tier 4: Code patterns
    'openai api_key language:python',
    'anthropic api_key language:python',
    'PERPLEXITY_API_KEY filename:.env',
    'pplx- filename:.env',
    'r8_ filename:.env',                     # Replicate
    'sk-or-v1- filename:.env',               # OpenRouter
    'csk- filename:.env',                    # Cerebras
    'ANTHROPIC_API_KEY filename:config',
]

# Rotation: scan 8 queries per run to stay under GitHub 10/hour limit
# Counter stored in DB so it persists across restarts
_QUERY_BATCH_SIZE = 8

def _get_query_offset() -> int:
    """Get and advance the rotating query offset from DB."""
    conn = _get_db()
    try:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS _scan_state
            (key TEXT PRIMARY KEY, value TEXT)
        """)
        row = conn.execute(
            "SELECT value FROM _scan_state WHERE key='gh_query_offset'"
        ).fetchone()
        offset = int(row[0]) if row else 0
        next_offset = (offset + _QUERY_BATCH_SIZE) % len(GITHUB_QUERIES)
        conn.execute(
            "INSERT OR REPLACE INTO _scan_state (key,value) VALUES ('gh_query_offset',?)",
            (str(next_offset),)
        )
        conn.commit()
        return offset
    except Exception:
        return 0
    finally:
        conn.close()


def scan_github() -> int:
    logger.info('[AICredLeak] Scanning GitHub...')
    conn = _get_db()
    new_count = 0
    seen_urls = set()

    # Rotate through queries — 8 per scan to stay under 10/hour limit
    offset = _get_query_offset()
    batch = (GITHUB_QUERIES[offset:offset+_QUERY_BATCH_SIZE] +
             GITHUB_QUERIES[:max(0, offset+_QUERY_BATCH_SIZE - len(GITHUB_QUERIES))])
    logger.info(f'[AICredLeak] GitHub batch {offset//8 + 1}: queries {offset+1}-{offset+len(batch)}')
    _scan_deadline = time.time() + 90  # 90s max for GitHub portion

    try:
        for query in batch:
            if time.time() > _scan_deadline:
                logger.info('[AICredLeak] GitHub time budget reached, stopping batch')
                break
            _rl('github', 2.0)
            try:
                r = requests.get(
                    'https://api.github.com/search/code',
                    headers=GITHUB_HEADERS,
                    params={'q': query, 'per_page': 10},
                    timeout=12
                )
                if r.status_code == 403:
                    logger.warning('[AICredLeak] GitHub rate limit hit — stopping batch')
                    break
                if r.status_code != 200:
                    continue

                for item in r.json().get('items', []):
                    html_url = item.get('html_url', '')
                    if html_url in seen_urls:
                        continue
                    seen_urls.add(html_url)

                    repo     = item.get('repository', {})
                    repo_name = repo.get('full_name', '')
                    owner    = repo.get('owner', {}).get('login', '')

                    # Fetch file content
                    _rl('github_raw', 1.5)
                    try:
                        rc = requests.get(
                            item.get('url', ''),
                            headers=GITHUB_HEADERS,
                            timeout=10
                        )
                        if rc.status_code != 200:
                            continue
                        file_data = rc.json()
                        if file_data.get('encoding') == 'base64':
                            content = base64.b64decode(
                                file_data.get('content', '')
                            ).decode('utf-8', errors='ignore')
                        else:
                            content = file_data.get('content', '')
                    except Exception:
                        content = item.get('name', '') + ' ' + item.get('path', '')

                    findings = scan_text(content, context_hint=query)
                    for f in findings:
                        data = {
                            **f,
                            'source_type':  'github',
                            'source_url':   html_url,
                            'github_repo':  repo_name,
                            'github_user':  owner,
                            'github_file':  item.get('path', ''),
                            'commit_hash':  '',
                        }
                        if _store(conn, data):
                            new_count += 1
                            _fire_alert(data)

            except Exception as e:
                logger.debug(f'[AICredLeak] GitHub query error "{query}": {e}')

        conn.commit()
    finally:
        conn.close()

    logger.info(f'[AICredLeak] GitHub: +{new_count} new')
    return new_count


# ═══════════════════════════════════════════════════════════════════════
# SOURCE 2: GitHub Gists
# ═══════════════════════════════════════════════════════════════════════

def scan_gists() -> int:
    logger.info('[AICredLeak] Scanning GitHub Gists...')
    conn = _get_db()
    new_count = 0

    try:
        # 3 gist queries max — shares GitHub code search quota (10/hour)
        # Rotate which 3 we use each scan
        _all_gist_q = [
            'OPENAI_API_KEY', 'ANTHROPIC_API_KEY',
            'sk-ant-', 'hf_token', 'GEMINI_API_KEY',
            'GROQ_API_KEY', 'gsk_', 'pplx-',
        ]
        _goff = _get_query_offset() % len(_all_gist_q)
        gist_queries = _all_gist_q[_goff:_goff+3]
        for query in gist_queries:
            _rl('github', 2.0)
            try:
                r = requests.get(
                    'https://api.github.com/search/code',
                    headers=GITHUB_HEADERS,
                    params={
                        'q': f'{query} user:gist',
                        'per_page': 10,
                    },
                    timeout=15
                )
                if r.status_code != 200:
                    continue

                for item in r.json().get('items', []):
                    _rl('github_raw', 1.5)
                    try:
                        rc = requests.get(
                            item.get('url',''),
                            headers=GITHUB_HEADERS, timeout=10
                        )
                        if rc.status_code != 200:
                            continue
                        file_data = rc.json()
                        content = (
                            base64.b64decode(file_data['content']).decode('utf-8','ignore')
                            if file_data.get('encoding') == 'base64'
                            else file_data.get('content','')
                        )
                        findings = scan_text(content, context_hint=query)
                        for f in findings:
                            data = {
                                **f,
                                'source_type': 'github_gist',
                                'source_url':  item.get('html_url',''),
                                'github_user': item.get('repository',{}).get('owner',{}).get('login',''),
                            }
                            if _store(conn, data):
                                new_count += 1
                                _fire_alert(data)
                    except Exception:
                        pass
            except Exception as e:
                logger.debug(f'[AICredLeak] Gist error: {e}')

        conn.commit()
    finally:
        conn.close()

    logger.info(f'[AICredLeak] Gists: +{new_count} new')
    return new_count


# ═══════════════════════════════════════════════════════════════════════
# SOURCE 3: IntelX Dark Web
# ═══════════════════════════════════════════════════════════════════════

def scan_intelx() -> int:
    if not INTELX_KEY:
        return 0
    logger.info('[AICredLeak] Scanning IntelX...')
    conn = _get_db()
    new_count = 0

    queries = [
        'sk-ant-api', 'OPENAI_API_KEY', 'hf_',
        'ANTHROPIC_API_KEY', 'AIzaSy', 'gsk_', 'nvapi-',
    ]

    try:
        for query in queries:
            _rl('intelx', 3.0)
            try:
                r = requests.post(
                    'https://2.intelx.io/intelligent/search',
                    headers={'x-key': INTELX_KEY, 'Content-Type': 'application/json'},
                    json={'term': query, 'maxresults': 10,
                          'media': 0, 'sort': 2, 'terminate': []},
                    timeout=15
                )
                if r.status_code != 200:
                    continue
                search_id = r.json().get('id', '')
                if not search_id:
                    continue

                time.sleep(3)
                r2 = requests.get(
                    f'https://2.intelx.io/intelligent/search/result?id={search_id}&limit=10',
                    headers={'x-key': INTELX_KEY}, timeout=15
                )
                if r2.status_code != 200:
                    continue

                for rec in r2.json().get('records', []):
                    content = rec.get('description', rec.get('name', ''))
                    findings = scan_text(content, context_hint=query)
                    for f in findings:
                        data = {
                            **f,
                            'source_type': 'intelx_dark_web',
                            'source_url':  str(rec.get('systemid', '')),
                        }
                        if _store(conn, data):
                            new_count += 1
                            _fire_alert(data)
            except Exception as e:
                logger.debug(f'[AICredLeak] IntelX error: {e}')

        conn.commit()
    finally:
        conn.close()

    logger.info(f'[AICredLeak] IntelX: +{new_count} new')
    return new_count


# ═══════════════════════════════════════════════════════════════════════
# SOURCE 4: Paste Sites (via Tor)
# ═══════════════════════════════════════════════════════════════════════

def scan_paste_sites() -> int:
    logger.info('[AICredLeak] Scanning paste sites...')
    conn = _get_db()
    new_count = 0

    queries = [
        'OPENAI_API_KEY', 'ANTHROPIC_API_KEY',
        'sk-ant-', 'hf_token', 'GEMINI_API_KEY',
    ]

    try:
        for query in queries:
            _rl('paste', 3.0)
            try:
                r = requests.get(
                    f'https://psbdmp.ws/api/v3/search/{requests.utils.quote(query)}',
                    proxies=TOR_PROXIES, timeout=20
                )
                if r.status_code != 200:
                    continue

                for item in r.json().get('data', [])[:5]:
                    paste_id = item.get('id', '')
                    text     = item.get('text', '')
                    findings = scan_text(text, context_hint=query)
                    for f in findings:
                        data = {
                            **f,
                            'source_type': 'paste_site',
                            'source_url':  f'https://pastebin.com/{paste_id}',
                        }
                        if _store(conn, data):
                            new_count += 1
                            _fire_alert(data)
            except Exception as e:
                logger.debug(f'[AICredLeak] Paste error: {e}')

        conn.commit()
    finally:
        conn.close()

    logger.info(f'[AICredLeak] Paste: +{new_count} new')
    return new_count


# ═══════════════════════════════════════════════════════════════════════
# SOURCE 5: HuggingFace public datasets (leak hotspot)
# ═══════════════════════════════════════════════════════════════════════

def scan_huggingface_datasets() -> int:
    logger.info('[AICredLeak] Scanning HuggingFace datasets...')
    conn = _get_db()
    new_count = 0

    try:
        # Search HF datasets for ones that might contain credentials
        _rl('huggingface', 3.0)
        r = requests.get(
            'https://huggingface.co/api/datasets',
            params={
                'search': 'api key credentials',
                'limit': 20,
                'full': 'false',
            },
            timeout=15
        )
        if r.status_code == 200:
            for dataset in r.json():
                ds_id = dataset.get('id', '')
                # Check README for accidentally committed keys
                _rl('huggingface', 2.0)
                try:
                    readme_r = requests.get(
                        f'https://huggingface.co/datasets/{ds_id}/raw/main/README.md',
                        timeout=10
                    )
                    if readme_r.status_code == 200:
                        findings = scan_text(readme_r.text, context_hint='huggingface dataset')
                        for f in findings:
                            data = {
                                **f,
                                'source_type': 'huggingface_dataset',
                                'source_url':  f'https://huggingface.co/datasets/{ds_id}',
                            }
                            if _store(conn, data):
                                new_count += 1
                                _fire_alert(data)
                except Exception:
                    pass

        conn.commit()
    except Exception as e:
        logger.debug(f'[AICredLeak] HuggingFace error: {e}')
    finally:
        conn.close()

    logger.info(f'[AICredLeak] HuggingFace: +{new_count} new')
    return new_count


# ═══════════════════════════════════════════════════════════════════════
# SOURCE 6: PyPI package source code
# ═══════════════════════════════════════════════════════════════════════

def scan_pypi() -> int:
    logger.info('[AICredLeak] Scanning PyPI packages...')
    conn = _get_db()
    new_count = 0

    # Recent AI-related packages that might have hardcoded keys
    try:
        _rl('pypi', 3.0)
        r = requests.get(
            'https://pypi.org/rss/updates.xml',
            timeout=15
        )
        if r.status_code == 200:
            feed = feedparser.parse(r.text)
            ai_keywords = ['openai', 'anthropic', 'llm', 'gpt', 'claude',
                           'gemini', 'langchain', 'hugging']
            for entry in feed.entries[:20]:
                title = entry.get('title', '').lower()
                if not any(kw in title for kw in ai_keywords):
                    continue
                # Get package info
                pkg_name = title.split()[0] if title else ''
                if not pkg_name:
                    continue
                _rl('pypi', 2.0)
                try:
                    pkg_r = requests.get(
                        f'https://pypi.org/pypi/{pkg_name}/json',
                        timeout=10
                    )
                    if pkg_r.status_code == 200:
                        pkg_data = pkg_r.json()
                        description = pkg_data.get('info', {}).get('description', '')
                        findings = scan_text(description, context_hint=pkg_name)
                        for f in findings:
                            data = {
                                **f,
                                'source_type': 'pypi',
                                'source_url':  f'https://pypi.org/project/{pkg_name}/',
                            }
                            if _store(conn, data):
                                new_count += 1
                                _fire_alert(data)
                except Exception:
                    pass

        conn.commit()
    except Exception as e:
        logger.debug(f'[AICredLeak] PyPI error: {e}')
    finally:
        conn.close()

    logger.info(f'[AICredLeak] PyPI: +{new_count} new')
    return new_count


# ═══════════════════════════════════════════════════════════════════════
# SOURCE 7: TruffleHog GitHub scan
# ═══════════════════════════════════════════════════════════════════════

def scan_trufflehog_ai_orgs() -> int:
    """Run TruffleHog against popular AI GitHub orgs."""
    import shutil, subprocess
    if not shutil.which('trufflehog'):
        return 0

    logger.info('[AICredLeak] Running TruffleHog on AI orgs...')
    conn = _get_db()
    new_count = 0

    ai_orgs = [
        'openai', 'anthropics', 'huggingface',
        'langchain-ai', 'microsoft', 'google-deepmind',
    ]

    try:
        for org in ai_orgs:
            try:
                result = subprocess.run(
                    ['trufflehog', 'github', '--org', org,
                     '--json', '--no-verification'],
                    capture_output=True, text=True, timeout=60
                )
                for line in result.stdout.splitlines():
                    try:
                        obj = json.loads(line)
                        raw = obj.get('Raw', obj.get('raw', ''))
                        det = obj.get('DetectorName', 'unknown')
                        meta = obj.get('SourceMetadata', {}).get('Data', {})
                        gh   = meta.get('Github', {})

                        findings = scan_text(str(raw), context_hint=det)
                        if not findings:
                            continue

                        for f in findings:
                            data = {
                                **f,
                                'source_type':  'trufflehog',
                                'source_url':   f"https://github.com/{org}/{gh.get('repository','')}/blob/{gh.get('commit','')}/{gh.get('file','')}",
                                'github_repo':  gh.get('repository', ''),
                                'github_user':  org,
                                'github_file':  gh.get('file', ''),
                                'commit_hash':  gh.get('commit', ''),
                            }
                            if _store(conn, data):
                                new_count += 1
                                _fire_alert(data)
                    except Exception:
                        pass
            except Exception as e:
                logger.debug(f'[AICredLeak] TruffleHog {org} error: {e}')

        conn.commit()
    finally:
        conn.close()

    logger.info(f'[AICredLeak] TruffleHog: +{new_count} new')
    return new_count


# ═══════════════════════════════════════════════════════════════════════
# ALERT
# ═══════════════════════════════════════════════════════════════════════

def _fire_alert(data: Dict):
    if not TELEGRAM_TOKEN or not TELEGRAM_CHAT:
        return
    msg = (
        f"{data.get('icon','🔑')} *AI CREDENTIAL LEAKED*\n\n"
        f"Provider: *{data['provider']}*\n"
        f"Type: `{data['credential_type']}`\n"
        f"Key: `{data['partial_key']}`\n"
        f"Severity: *{data['severity']}*\n"
        f"Source: {data.get('source_type','')}\n"
        f"Repo: `{data.get('github_repo','')}`\n\n"
        f"_VHunt → AI Credential Leaks_"
    )
    threading.Thread(
        target=lambda: requests.post(
            f'https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendMessage',
            json={'chat_id': TELEGRAM_CHAT, 'text': msg, 'parse_mode': 'Markdown'},
            timeout=10
        ),
        daemon=True
    ).start()


# ═══════════════════════════════════════════════════════════════════════
# MAIN ORCHESTRATOR
# ═══════════════════════════════════════════════════════════════════════


# ═══════════════════════════════════════════════════════════════════════
# SOURCE: GitLab public search (no API key needed)
# ═══════════════════════════════════════════════════════════════════════


# ═══════════════════════════════════════════════════════════════════════
# SOURCE: Sourcegraph — searches all public code, no auth needed
# ═══════════════════════════════════════════════════════════════════════

def scan_sourcegraph() -> int:
    """
    Sourcegraph.com public code search via REST API.
    Uses /.api/search?q= which returns JSON without GraphQL complexity.
    No auth needed. Rate limit ~10 req/min.
    """
    logger.info('[AICredLeak] Scanning Sourcegraph...')
    conn = _get_db()
    new_count = 0

    # select:content returns the actual file content lines that match
    # patterntype:regexp enables regex matching
    queries = [
        r'sk-ant-api03-[A-Za-z0-9_-]{20,} select:content patterntype:regexp file:\.env',
        r'AIzaSy[A-Za-z0-9_-]{33} select:content patterntype:regexp file:\.env',
        r'gsk_[A-Za-z0-9]{40,} select:content patterntype:regexp file:\.env',
        r'nvapi-[A-Za-z0-9_-]{60,} select:content patterntype:regexp file:\.env',
        r'hf_[A-Za-z0-9]{30,} select:content patterntype:regexp file:\.env',
        r'sk-proj-[A-Za-z0-9_-]{40,} select:content patterntype:regexp file:\.env',
    ]

    try:
        for query in queries[:3]:
            _rl('sourcegraph', 5.0)
            try:
                # SSE stream — only working Sourcegraph endpoint
                r = requests.get(
                    'https://sourcegraph.com/.api/search/stream',
                    params={'q': query + ' count:10', 'v': 'V3', 'display': 10},
                    headers={'Accept': 'text/event-stream',
                             'User-Agent': 'VHunt-CTI/5.0'},
                    timeout=20,
                    stream=True,
                )
                if r.status_code != 200:
                    continue

                event_type = None
                for raw_line in r.iter_lines(decode_unicode=True):
                    if not raw_line:
                        continue
                    if raw_line.startswith('event:'):
                        event_type = raw_line[6:].strip()
                        continue
                    if not raw_line.startswith('data:'):
                        continue
                    if event_type != 'matches':
                        continue
                    try:
                        matches = json.loads(raw_line[5:].strip())
                        for match in matches:
                            if match.get('type') != 'content':
                                continue
                            repo     = match.get('repository', '')
                            filepath = match.get('path', '')
                            commit   = match.get('commit', '')
                            url      = f'https://sourcegraph.com/{repo}/-/blob/{filepath}'
                            for chunk in match.get('chunkMatches', match.get('lineMatches', [])):
                                # Sourcegraph uses 'line' field, not 'content'
                                content = (chunk.get('line', '')
                                           or chunk.get('content', '')
                                           or chunk.get('preview', ''))
                                if not content:
                                    continue
                                findings = scan_text(content, context_hint=query)
                                for f in findings:
                                    rec = {
                                        **f,
                                        'source_type': 'sourcegraph',
                                        'source_url':  url,
                                        'github_repo': repo,
                                        'github_user': repo.split('/')[-1] if '/' in repo else '',
                                        'github_file': filepath,
                                        'commit_hash': commit,
                                    }
                                    if _store(conn, rec):
                                        new_count += 1
                                        _fire_alert(rec)
                    except Exception:
                        pass

            except Exception as e:
                logger.debug(f'[AICredLeak] Sourcegraph error: {e}')

        conn.commit()
    except Exception as e:
        logger.error(f'[AICredLeak] Sourcegraph error: {e}')
    finally:
        conn.close()

    logger.info(f'[AICredLeak] Sourcegraph: +{new_count} new')
    return new_count


# ═══════════════════════════════════════════════════════════════════════
# SOURCE: grep.app — fast regex search across public repos
# ═══════════════════════════════════════════════════════════════════════

def scan_grep_app() -> int:
    """
    grep.app searches ~500k public GitHub repos with regex.
    No auth needed. Returns file snippets containing matches.
    """
    logger.info('[AICredLeak] Scanning grep.app...')
    conn = _get_db()
    new_count = 0

    # Regex patterns that match real leaked keys
    patterns = [
        r'sk-ant-api03-[A-Za-z0-9\-_]{90,}',    # Anthropic
        r'AIzaSy[A-Za-z0-9\-_]{33}',             # Google
        r'gsk_[A-Za-z0-9]{52}',                  # Groq
        r'nvapi-[A-Za-z0-9\-_]{80,}',            # NVIDIA
        r'hf_[A-Za-z0-9]{34,}',                  # HuggingFace
    ]

    try:
        for pattern in patterns[:3]:  # 3 per scan
            _rl('grep_app', 4.0)
            try:
                r = requests.get(
                    'https://grep.app/api/search',
                    params={
                        'q':      pattern,
                        'regexp': 'true',
                        'case':   'true',
                        'page':   1,
                    },
                    headers={
                        'User-Agent': 'Mozilla/5.0',
                        'Accept':     'application/json',
                    },
                    timeout=15,
                )
                if r.status_code != 200:
                    continue

                hits = r.json().get('hits', {}).get('hits', [])
                for hit in hits:
                    try:
                        repo     = hit.get('repo', {}).get('raw', '')
                        filepath = hit.get('path', {}).get('raw', '')
                        # Content is in snippets
                        for snippet in hit.get('content', {}).get('snippet', []):
                            content = snippet.get('fragment', '')
                            url     = f'https://github.com/{repo}/blob/HEAD/{filepath}'

                            findings = scan_text(content, context_hint=pattern)
                            for f in findings:
                                rec = {
                                    **f,
                                    'source_type': 'grep_app',
                                    'source_url':  url,
                                    'github_repo': repo,
                                    'github_user': repo.split('/')[0] if '/' in repo else '',
                                    'github_file': filepath,
                                    'commit_hash': '',
                                }
                                if _store(conn, rec):
                                    new_count += 1
                                    _fire_alert(rec)
                    except Exception:
                        pass

            except Exception as e:
                logger.debug(f'[AICredLeak] grep.app query error: {e}')

        conn.commit()
    except Exception as e:
        logger.error(f'[AICredLeak] grep.app error: {e}')
    finally:
        conn.close()

    logger.info(f'[AICredLeak] grep.app: +{new_count} new')
    return new_count


def scan_gitlab() -> int:
    """
    Search GitLab.com public repos for leaked AI credentials.
    Uses GitLab's public search API — no auth needed, 10 req/min limit.
    """
    logger.info('[AICredLeak] Scanning GitLab...')
    conn = _get_db()
    new_count = 0

    queries = [
        'OPENAI_API_KEY',
        'ANTHROPIC_API_KEY',
        'AIzaSy',
        'sk-ant-api',
        'GROQ_API_KEY',
        'nvapi-',
    ]

    try:
        for query in queries[:3]:  # 3 per scan to avoid rate limit
            _rl('gitlab', 3.0)
            try:
                r = requests.get(
                    'https://gitlab.com/api/v4/search',
                    params={'scope': 'blobs', 'search': query, 'per_page': 10},
                    headers={'User-Agent': 'VHunt-CTI/5.0'},
                    timeout=15,
                )
                if r.status_code == 429:
                    logger.warning('[AICredLeak] GitLab rate limit')
                    break
                if r.status_code != 200:
                    continue

                for item in r.json():
                    try:
                        content = item.get('data', '')
                        ref      = item.get('ref', '')
                        path     = item.get('path', '')
                        proj_id  = item.get('project_id', '')
                        url      = f'https://gitlab.com/{proj_id}/-/blob/{ref}/{path}'

                        findings = scan_text(content, context_hint=query)
                        for f in findings:
                            data = {
                                **f,
                                'source_type': 'gitlab',
                                'source_url':  url,
                                'github_repo': str(proj_id),
                                'github_user': '',
                                'github_file': path,
                                'commit_hash': ref,
                            }
                            if _store(conn, data):
                                new_count += 1
                                _fire_alert(data)
                    except Exception:
                        pass

            except Exception as e:
                logger.debug(f'[AICredLeak] GitLab query error: {e}')

        conn.commit()
    except Exception as e:
        logger.error(f'[AICredLeak] GitLab scan error: {e}')
    finally:
        conn.close()

    logger.info(f'[AICredLeak] GitLab: +{new_count} new')
    return new_count


# ═══════════════════════════════════════════════════════════════════════
# SOURCE: npm registry — devs accidentally publish AI keys in packages
# ═══════════════════════════════════════════════════════════════════════

def scan_npm() -> int:
    """
    Search npm registry for recently published packages that contain
    leaked AI credentials in their source. Checks package.json and
    index.js of recent AI-related packages.
    Uses registry.npmjs.org — no auth needed.
    """
    logger.info('[AICredLeak] Scanning npm...')
    conn = _get_db()
    new_count = 0

    # Search for recently published packages with AI-related names
    # that commonly contain hardcoded keys
    searches = [
        'openai-wrapper',
        'claude-api',
        'gemini-helper',
        'anthropic-client',
        'chatgpt-bot',
        'ai-assistant',
    ]

    try:
        for term in searches[:3]:  # 3 per scan
            _rl('npm', 2.0)
            try:
                r = requests.get(
                    f'https://registry.npmjs.org/-/v1/search',
                    params={'text': term, 'size': 5},
                    timeout=10,
                    headers={'User-Agent': 'VHunt-CTI/5.0'},
                )
                if r.status_code != 200:
                    continue

                for pkg in r.json().get('objects', []):
                    name    = pkg.get('package', {}).get('name', '')
                    version = pkg.get('package', {}).get('version', '')
                    if not name:
                        continue

                    # Fetch the package tarball index to get source files
                    _rl('npm', 1.5)
                    try:
                        meta = requests.get(
                            f'https://registry.npmjs.org/{name}/latest',
                            timeout=8,
                            headers={'User-Agent': 'VHunt-CTI/5.0'},
                        )
                        if meta.status_code != 200:
                            continue

                        # Check README and description for leaked keys
                        d       = meta.json()
                        content = (
                            d.get('readme', '') + ' ' +
                            d.get('description', '') + ' ' +
                            json.dumps(d.get('scripts', {}))
                        )

                        findings = scan_text(content, context_hint=name)
                        for f in findings:
                            url  = f'https://www.npmjs.com/package/{name}'
                            data = {
                                **f,
                                'source_type': 'npm',
                                'source_url':  url,
                                'github_repo': name,
                                'github_user': d.get('_npmUser', {}).get('name', ''),
                                'github_file': 'package README/description',
                                'commit_hash': version,
                            }
                            if _store(conn, data):
                                new_count += 1
                                _fire_alert(data)
                    except Exception:
                        pass

            except Exception as e:
                logger.debug(f'[AICredLeak] npm search error: {e}')

        conn.commit()
    except Exception as e:
        logger.error(f'[AICredLeak] npm scan error: {e}')
    finally:
        conn.close()

    logger.info(f'[AICredLeak] npm: +{new_count} new')
    return new_count



# ═══════════════════════════════════════════════════════════════════════
# SOURCE: GitHub recent AI repos — scan newly created repos
# ═══════════════════════════════════════════════════════════════════════

def scan_recent_repos() -> int:
    """
    Search recently created GitHub repos with AI-related names.
    New repos often have hardcoded keys before devs learn better.
    Uses GitHub search API (counts against core limit, not code search).
    """
    logger.info('[AICredLeak] Scanning recent AI repos...')
    conn = _get_db()
    new_count = 0

    # Search recently pushed repos with AI names
    repo_queries = [
        'chatgpt bot in:name pushed:>2025-01-01',
        'openai api key in:name pushed:>2025-01-01',
        'claude anthropic in:name pushed:>2025-01-01',
    ]

    try:
        for rq in repo_queries[:2]:
            _rl('github_repos', 2.0)
            try:
                r = requests.get(
                    'https://api.github.com/search/repositories',
                    headers=GITHUB_HEADERS,
                    params={'q': rq, 'sort': 'updated', 'per_page': 5},
                    timeout=15,
                )
                if r.status_code != 200:
                    continue

                for repo in r.json().get('items', []):
                    full_name = repo.get('full_name', '')
                    if not full_name:
                        continue
                    # Fetch README — most key leaks are there
                    _rl('github_raw', 1.5)
                    try:
                        rc = requests.get(
                            f'https://api.github.com/repos/{full_name}/readme',
                            headers=GITHUB_HEADERS,
                            timeout=10,
                        )
                        if rc.status_code != 200:
                            continue
                        import base64 as _b64
                        content = _b64.b64decode(
                            rc.json().get('content', '')
                        ).decode('utf-8', errors='ignore')

                        findings = scan_text(content, context_hint=full_name)
                        for f in findings:
                            url = f'https://github.com/{full_name}'
                            rec = {
                                **f,
                                'source_type': 'github_readme',
                                'source_url':  url,
                                'github_repo': full_name,
                                'github_user': full_name.split('/')[0],
                                'github_file': 'README',
                                'commit_hash': '',
                            }
                            if _store(conn, rec):
                                new_count += 1
                                _fire_alert(rec)
                    except Exception:
                        pass

            except Exception as e:
                logger.debug(f'[AICredLeak] Recent repos error: {e}')

        conn.commit()
    except Exception as e:
        logger.error(f'[AICredLeak] Recent repos error: {e}')
    finally:
        conn.close()

    logger.info(f'[AICredLeak] PublicRepos: +{new_count} new')
    return new_count


# ═══════════════════════════════════════════════════════════════════════
# SOURCE: Docker Hub — scan image descriptions and Dockerfiles
# ═══════════════════════════════════════════════════════════════════════

def scan_dockerhub() -> int:
    """
    Search Docker Hub for AI-related images whose descriptions or
    linked GitHub repos contain leaked credentials.
    Uses Docker Hub public API — no auth needed.
    """
    logger.info('[AICredLeak] Scanning Docker Hub...')
    conn = _get_db()
    new_count = 0

    searches = ['openai', 'anthropic claude', 'ollama llm', 'chatgpt api']

    try:
        for term in searches[:2]:
            _rl('dockerhub', 3.0)
            try:
                r = requests.get(
                    'https://hub.docker.com/v2/search/repositories/',
                    params={'query': term, 'page_size': 5},
                    headers={'User-Agent': 'VHunt-CTI/5.0'},
                    timeout=10,
                )
                if r.status_code != 200:
                    continue

                for img in r.json().get('results', []):
                    content = (
                        img.get('short_description', '') + ' ' +
                        img.get('description', '')
                    )
                    name = img.get('repo_name', '')
                    url  = f'https://hub.docker.com/r/{name}'

                    findings = scan_text(content, context_hint=term)
                    for f in findings:
                        rec = {
                            **f,
                            'source_type': 'dockerhub',
                            'source_url':  url,
                            'github_repo': name,
                            'github_user': name.split('/')[0] if '/' in name else '',
                            'github_file': 'image description',
                            'commit_hash': '',
                        }
                        if _store(conn, rec):
                            new_count += 1
                            _fire_alert(rec)

            except Exception as e:
                logger.debug(f'[AICredLeak] DockerHub error: {e}')

        conn.commit()
    except Exception as e:
        logger.error(f'[AICredLeak] DockerHub error: {e}')
    finally:
        conn.close()

    logger.info(f'[AICredLeak] DockerHub: +{new_count} new')
    return new_count


def run_scan() -> Dict:
    logger.info('[AICredLeak] Starting full scan...')
    summary = {
        'scanned_at':  datetime.now().isoformat(),
        'new_leaks':   0,
        'sources':     {}
    }
    sources = [
        ('GitHub',      scan_github),       # 8 queries/scan, rotates 24 total
        ('Gists',       scan_gists),        # GitHub gists — devs paste keys here
        ('Sourcegraph', scan_sourcegraph),  # public code search, no auth
        ('PublicRepos', scan_recent_repos), # newly created AI repos on GitHub
        ('DockerHub',   scan_dockerhub),    # Docker images with hardcoded keys
        # REMOVED: grep.app (Vercel bot block), GitLab (requires auth),
        #          npm (0 results), IntelX (quota=0),
        #          HuggingFace (0 results), PyPI (0 results),
        #          TruffleHog (hangs)
    ]
    for name, fn in sources:
        try:
            count = fn()
            summary['sources'][name] = count
            summary['new_leaks'] += count
        except Exception as e:
            logger.error(f'[AICredLeak] {name} error: {e}')
            summary['sources'][name] = 0

    logger.info(f'[AICredLeak] Scan complete — {summary["new_leaks"]} new leaks')
    return summary


# ═══════════════════════════════════════════════════════════════════════
# QUERY FUNCTIONS
# ═══════════════════════════════════════════════════════════════════════

def get_stats() -> Dict:
    conn = _get_db()
    try:
        total    = conn.execute('SELECT COUNT(*) FROM ai_credential_leaks').fetchone()[0]
        new      = conn.execute("SELECT COUNT(*) FROM ai_credential_leaks WHERE status='new'").fetchone()[0]
        critical = conn.execute("SELECT COUNT(*) FROM ai_credential_leaks WHERE severity='CRITICAL'").fetchone()[0]
        high     = conn.execute("SELECT COUNT(*) FROM ai_credential_leaks WHERE severity='HIGH'").fetchone()[0]
        valid    = conn.execute("SELECT COUNT(*) FROM ai_credential_leaks WHERE is_valid=1").fetchone()[0]
        today    = conn.execute("SELECT COUNT(*) FROM ai_credential_leaks WHERE date(found_at)=date('now')").fetchone()[0]
        by_provider = conn.execute("""
            SELECT provider, COUNT(*) as cnt
            FROM ai_credential_leaks
            GROUP BY provider ORDER BY cnt DESC
        """).fetchall()
        by_source = conn.execute("""
            SELECT source_type, COUNT(*) as cnt
            FROM ai_credential_leaks
            GROUP BY source_type ORDER BY cnt DESC
        """).fetchall()
        return {
            'total': total, 'new': new, 'critical': critical,
            'high': high, 'valid': valid, 'today': today,
            'by_provider': [dict(r) for r in by_provider],
            'by_source':   [dict(r) for r in by_source],
        }
    finally:
        conn.close()


def get_leaks(provider: str = None, severity: str = None,
              status: str = None, limit: int = 200) -> List[Dict]:
    conn = _get_db()
    try:
        q = 'SELECT * FROM ai_credential_leaks WHERE false_positive=0'
        params = []
        if provider:
            q += ' AND provider=?'; params.append(provider)
        if severity:
            q += ' AND severity=?'; params.append(severity)
        if status:
            q += ' AND status=?'; params.append(status)
        q += ' ORDER BY found_at DESC LIMIT ?'; params.append(limit)
        return [dict(r) for r in conn.execute(q, params).fetchall()]
    finally:
        conn.close()


def update_status(leak_id: int, status: str) -> bool:
    conn = _get_db()
    try:
        conn.execute('UPDATE ai_credential_leaks SET status=? WHERE id=?',
                     (status, leak_id))
        conn.commit()
        return True
    except Exception:
        return False
    finally:
        conn.close()


def mark_false_positive(leak_id: int) -> bool:
    conn = _get_db()
    try:
        conn.execute(
            'UPDATE ai_credential_leaks SET false_positive=1, status="false_positive" WHERE id=?',
            (leak_id,)
        )
        conn.commit()
        return True
    except Exception:
        return False
    finally:
        conn.close()


def get_providers() -> List[str]:
    return [spec['provider'] for spec in AI_PATTERNS.values()]


if __name__ == '__main__':
    logging.basicConfig(level=logging.INFO)
    init_tables()
    print(run_scan())
