"""
VHunt Intel Scanner — Shared Base Module
==========================================
File: /opt/vhunt/modules/intel_scanner.py

Shared utilities used by:
  - credential_leak_monitor.py
  - brand_lookalike_monitor.py
  - secret_scanner.py

Provides:
  - GitHub API client (rate-limited)
  - TruffleHog / Gitleaks / Trivy subprocess wrappers
  - IntelX query wrapper (reuses existing INTELX_API_KEY)
  - BreachDirectory API wrapper
  - ProjectDiscovery credential monitoring
  - Tor-aware paste fetcher (reuses existing Tor connection)
  - Shannon entropy calculator
  - Secret masking + hashing utilities
"""

import os
import re
import sys
import json
import math
import time
import shutil
import hashlib
import logging
import tempfile
import requests
import subprocess
import threading
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple, Any

logger = logging.getLogger(__name__)

# ── Load API keys from VHunt .env ─────────────────────────────────────
def _load_env():
    env = {}
    env_path = '/opt/vhunt/.env'
    try:
        with open(env_path) as f:
            for line in f:
                line = line.strip()
                if '=' in line and not line.startswith('#'):
                    k, _, v = line.partition('=')
                    env[k.strip()] = v.strip().strip('"').strip("'")
    except Exception:
        pass
    return env

_ENV = _load_env()

INTELX_KEY       = _ENV.get('INTELX_API_KEY', '')
GITHUB_TOKEN     = _ENV.get('GITHUB_TOKEN', '')
VIRUSTOTAL_KEY   = _ENV.get('VIRUSTOTAL_API_KEY', '')
TELEGRAM_TOKEN   = _ENV.get('TELEGRAM_BOT_TOKEN', '')
TELEGRAM_CHAT    = _ENV.get('TELEGRAM_CHAT_ID', '')

# BreachDirectory — free tier, 100 req/day
BREACHDIRECTORY_KEY = _ENV.get('BREACHDIRECTORY_API_KEY', '')

# ProjectDiscovery — community tier
PDCP_API_KEY = _ENV.get('PDCP_API_KEY', '')

# Tor proxy (VHunt already runs Tor)
TOR_PROXIES = {
    'http':  'socks5h://127.0.0.1:9050',
    'https': 'socks5h://127.0.0.1:9050'
}

GITHUB_HEADERS = {
    'Accept': 'application/vnd.github+json',
    'X-GitHub-Api-Version': '2022-11-28',
}
if GITHUB_TOKEN:
    GITHUB_HEADERS['Authorization'] = f'Bearer {GITHUB_TOKEN}'

# ── Rate limiter ──────────────────────────────────────────────────────
_rate_locks: Dict[str, threading.Lock] = {}
_rate_times: Dict[str, float] = {}

def _rate_limit(key: str, min_interval: float = 1.0):
    if key not in _rate_locks:
        _rate_locks[key] = threading.Lock()
    with _rate_locks[key]:
        now = time.time()
        last = _rate_times.get(key, 0)
        wait = min_interval - (now - last)
        if wait > 0:
            time.sleep(wait)
        _rate_times[key] = time.time()


# ═══════════════════════════════════════════════════════════════════════
# GITHUB API
# ═══════════════════════════════════════════════════════════════════════

def github_search_code(query: str, org: str = None,
                        per_page: int = 30) -> List[Dict]:
    """Search GitHub public code for a pattern."""
    _rate_limit('github', 2.0)
    q = f'{query} org:{org}' if org else query
    try:
        r = requests.get(
            'https://api.github.com/search/code',
            headers=GITHUB_HEADERS,
            params={'q': q, 'per_page': per_page},
            timeout=15
        )
        if r.status_code == 200:
            return r.json().get('items', [])
        elif r.status_code == 403:
            logger.warning('[IntelScanner] GitHub rate limit hit')
        return []
    except Exception as e:
        logger.error(f'[IntelScanner] GitHub code search error: {e}')
        return []


def github_search_repos(org: str, per_page: int = 50) -> List[Dict]:
    """List public repos for a GitHub org."""
    _rate_limit('github', 1.0)
    try:
        r = requests.get(
            f'https://api.github.com/orgs/{org}/repos',
            headers=GITHUB_HEADERS,
            params={'type': 'public', 'per_page': per_page, 'sort': 'updated'},
            timeout=15
        )
        if r.status_code == 200:
            return r.json()
        return []
    except Exception as e:
        logger.error(f'[IntelScanner] GitHub repo list error: {e}')
        return []


def github_search_gists(username: str) -> List[Dict]:
    """List public gists for a GitHub user."""
    _rate_limit('github', 1.0)
    try:
        r = requests.get(
            f'https://api.github.com/users/{username}/gists',
            headers=GITHUB_HEADERS,
            params={'per_page': 30},
            timeout=15
        )
        return r.json() if r.status_code == 200 else []
    except Exception as e:
        logger.error(f'[IntelScanner] GitHub gist error: {e}')
        return []


def clone_repo_temp(repo_url: str) -> Optional[str]:
    """Clone a repo to a temp dir. Returns path or None."""
    tmp = tempfile.mkdtemp(prefix='vhunt_scan_')
    try:
        result = subprocess.run(
            ['git', 'clone', '--depth', '1', '--quiet', repo_url, tmp],
            capture_output=True, timeout=60
        )
        if result.returncode == 0:
            return tmp
        shutil.rmtree(tmp, ignore_errors=True)
        return None
    except Exception as e:
        shutil.rmtree(tmp, ignore_errors=True)
        logger.error(f'[IntelScanner] Clone error {repo_url}: {e}')
        return None


def cleanup_temp(path: str):
    """Remove temp directory safely."""
    if path and path.startswith('/tmp'):
        shutil.rmtree(path, ignore_errors=True)


# ═══════════════════════════════════════════════════════════════════════
# TRUFFLEHOG
# ═══════════════════════════════════════════════════════════════════════

def run_trufflehog_github(org: str = None,
                           repo_url: str = None) -> List[Dict]:
    """
    Run TruffleHog against a GitHub org or specific repo.
    Returns list of findings (JSON parsed).
    Passive only — verification disabled.
    """
    if not shutil.which('trufflehog'):
        logger.warning('[IntelScanner] TruffleHog not installed')
        return []

    cmd = ['trufflehog', '--json', '--no-verification']
    if org:
        cmd += ['github', '--org', org]
    elif repo_url:
        cmd += ['git', repo_url]
    else:
        return []

    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=120
        )
        findings = []
        for line in result.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                findings.append(obj)
            except json.JSONDecodeError:
                continue
        logger.info(f'[TruffleHog] Found {len(findings)} secrets')
        return findings
    except subprocess.TimeoutExpired:
        logger.warning('[TruffleHog] Scan timed out')
        return []
    except Exception as e:
        logger.error(f'[TruffleHog] Error: {e}')
        return []


# ═══════════════════════════════════════════════════════════════════════
# GITLEAKS
# ═══════════════════════════════════════════════════════════════════════

def run_gitleaks(repo_path: str) -> List[Dict]:
    """
    Run Gitleaks on a local repo path.
    Returns list of findings.
    """
    if not shutil.which('gitleaks'):
        logger.warning('[IntelScanner] Gitleaks not installed')
        return []

    out_file = os.path.join(repo_path, '.gitleaks_report.json')
    try:
        subprocess.run(
            ['gitleaks', 'detect',
             '--source', repo_path,
             '--report-format', 'json',
             '--report-path', out_file,
             '--no-git',
             '--exit-code', '0'],
            capture_output=True, timeout=60
        )
        if os.path.exists(out_file):
            with open(out_file) as f:
                data = json.load(f)
            os.remove(out_file)
            logger.info(f'[Gitleaks] Found {len(data)} secrets')
            return data if isinstance(data, list) else []
        return []
    except subprocess.TimeoutExpired:
        logger.warning('[Gitleaks] Scan timed out')
        return []
    except Exception as e:
        logger.error(f'[Gitleaks] Error: {e}')
        return []


# ═══════════════════════════════════════════════════════════════════════
# TRIVY SECRET SCAN
# ═══════════════════════════════════════════════════════════════════════

def run_trivy_secrets(path: str) -> List[Dict]:
    """
    Run Trivy filesystem secret scan.
    Covers IaC files, Dockerfiles, K8s manifests, source code.
    Returns list of findings.
    """
    if not shutil.which('trivy'):
        logger.warning('[IntelScanner] Trivy not installed')
        return []

    out_file = tempfile.mktemp(suffix='.json')
    try:
        subprocess.run(
            ['trivy', 'fs',
             '--scanners', 'secret',
             '--format', 'json',
             '--output', out_file,
             '--quiet',
             path],
            capture_output=True, timeout=90
        )
        if os.path.exists(out_file):
            with open(out_file) as f:
                data = json.load(f)
            os.remove(out_file)
            findings = []
            for result in data.get('Results', []):
                for secret in result.get('Secrets', []):
                    secret['_file'] = result.get('Target', '')
                    findings.append(secret)
            logger.info(f'[Trivy] Found {len(findings)} secrets')
            return findings
        return []
    except subprocess.TimeoutExpired:
        logger.warning('[Trivy] Scan timed out')
        return []
    except Exception as e:
        logger.error(f'[Trivy] Error: {e}')
        return []


# ═══════════════════════════════════════════════════════════════════════
# INTELX
# ═══════════════════════════════════════════════════════════════════════

def search_intelx(query: str, max_results: int = 20) -> List[Dict]:
    """Search IntelX for a query string (paste sites, dark web)."""
    if not INTELX_KEY:
        return []
    _rate_limit('intelx', 2.0)
    try:
        # Step 1: Submit search
        r = requests.post(
            'https://2.intelx.io/intelligent/search',
            headers={'x-key': INTELX_KEY,
                     'Content-Type': 'application/json'},
            json={'term': query, 'maxresults': max_results,
                  'media': 0, 'sort': 2, 'terminate': []},
            timeout=15
        )
        if r.status_code != 200:
            return []
        search_id = r.json().get('id', '')
        if not search_id:
            return []

        # Step 2: Poll results
        time.sleep(3)
        r2 = requests.get(
            f'https://2.intelx.io/intelligent/search/result?id={search_id}&limit={max_results}',
            headers={'x-key': INTELX_KEY},
            timeout=15
        )
        if r2.status_code == 200:
            return r2.json().get('records', [])
        return []
    except Exception as e:
        logger.error(f'[IntelScanner] IntelX error: {e}')
        return []


# ═══════════════════════════════════════════════════════════════════════
# BREACHDIRECTORY
# ═══════════════════════════════════════════════════════════════════════

def search_breachdirectory(query: str,
                            func: str = 'auto') -> Dict:
    """
    Query BreachDirectory API.
    func: 'auto' (email/domain/password/hash/username)
    Returns raw API response dict.
    Free tier: 100 requests/day.
    """
    if not BREACHDIRECTORY_KEY:
        logger.warning('[BreachDirectory] No API key configured')
        return {}
    _rate_limit('breachdirectory', 1.5)
    try:
        r = requests.get(
            'https://breachdirectory.p.rapidapi.com/',
            headers={
                'X-RapidAPI-Key': BREACHDIRECTORY_KEY,
                'X-RapidAPI-Host': 'breachdirectory.p.rapidapi.com'
            },
            params={'func': func, 'term': query},
            timeout=15
        )
        if r.status_code == 200:
            return r.json()
        logger.warning(f'[BreachDirectory] HTTP {r.status_code}')
        return {}
    except Exception as e:
        logger.error(f'[BreachDirectory] Error: {e}')
        return {}


def search_breachdirectory_domain(domain: str) -> List[Dict]:
    """
    Search BreachDirectory for all leaked credentials for a domain.
    Returns list of {email, password_hash, sources} dicts.
    """
    result = search_breachdirectory(domain, func='domain')
    leaks = []
    if not result:
        return leaks

    # BreachDirectory returns 'result' list with found entries
    for entry in result.get('result', []):
        leaks.append({
            'email':         entry.get('email', ''),
            'password_hash': entry.get('password', ''),
            'sha1':          entry.get('sha1', ''),
            'sources':       entry.get('sources', []),
            'found_at':      datetime.now().isoformat(),
            'source':        'breachdirectory'
        })
    return leaks


# ═══════════════════════════════════════════════════════════════════════
# PROJECTDISCOVERY CREDENTIAL MONITORING
# ═══════════════════════════════════════════════════════════════════════

def search_projectdiscovery_creds(domain: str) -> List[Dict]:
    """
    Query ProjectDiscovery community credential monitoring API.
    Cross-references domain against malware stealer logs.
    """
    if not PDCP_API_KEY:
        # Fallback: use their public endpoint (limited)
        logger.info('[PD] No PDCP key — using public endpoint')

    _rate_limit('projectdiscovery', 2.0)
    try:
        headers = {'Content-Type': 'application/json'}
        if PDCP_API_KEY:
            headers['X-Api-Key'] = PDCP_API_KEY

        r = requests.get(
            f'https://api.projectdiscovery.io/v1/credential/domain/{domain}',
            headers=headers,
            timeout=15
        )
        if r.status_code == 200:
            data = r.json()
            results = []
            for item in data.get('data', []):
                results.append({
                    'email':      item.get('email', ''),
                    'password':   item.get('password', ''),
                    'source':     item.get('source', 'stealer_log'),
                    'date':       item.get('date', ''),
                    'domain':     domain,
                    'found_via':  'projectdiscovery'
                })
            return results
        return []
    except Exception as e:
        logger.error(f'[ProjectDiscovery] Error: {e}')
        return []


# ═══════════════════════════════════════════════════════════════════════
# TOR PASTE SCRAPER
# ═══════════════════════════════════════════════════════════════════════

PASTE_SITES = [
    'https://pastebin.com/api/api_post.php',
]

PASTE_SEARCH_URLS = [
    'https://psbdmp.ws/api/v3/search/{query}',
    'https://pastebin.com/search?q={query}',
]

def search_paste_sites(query: str,
                        use_tor: bool = True) -> List[Dict]:
    """
    Search paste sites for a query via Tor.
    Returns list of {url, preview, found_at} dicts.
    """
    proxies = TOR_PROXIES if use_tor else {}
    results = []

    # psbdmp.ws — paste search engine (Tor-accessible)
    try:
        _rate_limit('paste', 3.0)
        r = requests.get(
            f'https://psbdmp.ws/api/v3/search/{requests.utils.quote(query)}',
            proxies=proxies, timeout=20
        )
        if r.status_code == 200:
            data = r.json()
            for item in data.get('data', [])[:10]:
                results.append({
                    'url':      f'https://pastebin.com/{item.get("id", "")}',
                    'preview':  item.get('text', '')[:500],
                    'date':     item.get('time', ''),
                    'source':   'psbdmp',
                    'found_at': datetime.now().isoformat()
                })
    except Exception as e:
        logger.debug(f'[Paste] psbdmp error: {e}')

    return results


# ═══════════════════════════════════════════════════════════════════════
# SHANNON ENTROPY
# ═══════════════════════════════════════════════════════════════════════

def shannon_entropy(text: str) -> float:
    """Calculate Shannon entropy of a string. >4.5 = likely secret."""
    if not text:
        return 0.0
    freq = {}
    for c in text:
        freq[c] = freq.get(c, 0) + 1
    length = len(text)
    entropy = 0.0
    for count in freq.values():
        p = count / length
        if p > 0:
            entropy -= p * math.log2(p)
    return round(entropy, 4)


def is_high_entropy(text: str, threshold: float = 4.5,
                     min_len: int = 20) -> bool:
    """Return True if text looks like a random secret."""
    if len(text) < min_len:
        return False
    return shannon_entropy(text) >= threshold


# ═══════════════════════════════════════════════════════════════════════
# SECRET UTILITIES
# ═══════════════════════════════════════════════════════════════════════

def mask_secret(value: str) -> str:
    """Display first 6 + last 4 chars: AKIAVH****PROD"""
    if not value or len(value) < 12:
        return '****'
    return value[:6] + '****' + value[-4:]


def hash_secret(value: str) -> str:
    """SHA256 of the full secret for deduplication."""
    return hashlib.sha256(value.encode('utf-8')).hexdigest()


def severity_from_type(secret_type: str) -> str:
    """Map secret type to severity level."""
    critical = {'aws_secret', 'gcp_key', 'azure_secret',
                 'private_key_rsa', 'private_key_ec',
                 'anthropic_key', 'openai_key', 'stripe_live'}
    high     = {'github_token', 'gitlab_token', 'database_url',
                 'huggingface_token', 'twilio_key', 'sendgrid_key'}
    medium   = {'slack_token', 'npm_token', 'pypi_token',
                 'mailgun_key', 'datadog_key'}

    t = secret_type.lower()
    if any(k in t for k in critical):
        return 'CRITICAL'
    if any(k in t for k in high):
        return 'HIGH'
    if any(k in t for k in medium):
        return 'MEDIUM'
    return 'LOW'


# ═══════════════════════════════════════════════════════════════════════
# TELEGRAM ALERT (reuses VHunt pattern)
# ═══════════════════════════════════════════════════════════════════════

def send_telegram_alert(message: str):
    """Send Telegram alert using VHunt's configured bot."""
    if not TELEGRAM_TOKEN or not TELEGRAM_CHAT:
        return
    try:
        requests.post(
            f'https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendMessage',
            json={'chat_id': TELEGRAM_CHAT,
                  'text': message,
                  'parse_mode': 'Markdown'},
            timeout=10
        )
    except Exception as e:
        logger.error(f'[IntelScanner] Telegram error: {e}')


# ═══════════════════════════════════════════════════════════════════════
# TOOL AVAILABILITY CHECK
# ═══════════════════════════════════════════════════════════════════════

def check_tools() -> Dict[str, bool]:
    """Check which external tools are installed."""
    tools = {
        'trufflehog': bool(shutil.which('trufflehog')),
        'gitleaks':   bool(shutil.which('gitleaks')),
        'trivy':      bool(shutil.which('trivy')),
        'git':        bool(shutil.which('git')),
        'tor':        _check_tor(),
    }
    return tools


def _check_tor() -> bool:
    try:
        r = requests.get('https://check.torproject.org/api/ip',
                         proxies=TOR_PROXIES, timeout=10)
        return r.json().get('IsTor', False)
    except Exception:
        return False


def get_tool_install_commands() -> List[str]:
    """Return install commands for missing tools."""
    missing = [k for k, v in check_tools().items()
               if not v and k != 'tor']
    cmds = []
    install_map = {
        'trufflehog': 'curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh | sh -s -- -b /usr/local/bin',
        'gitleaks':   'apt-get install -y gitleaks',
        'trivy':      'apt-get install -y trivy',
        'git':        'apt-get install -y git',
    }
    for tool in missing:
        if tool in install_map:
            cmds.append(install_map[tool])
    return cmds
