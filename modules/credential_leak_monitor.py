"""
VHunt Credential Leak Monitor
==============================
File: /opt/vhunt/modules/credential_leak_monitor.py

Monitors for domain@company.com:password combos across:
  - BreachDirectory API    (breach database)
  - ProjectDiscovery       (stealer log cross-reference)
  - IntelX                 (dark web + paste sites)
  - TruffleHog             (GitHub public repos of target org)
  - Paste site scraper     (via Tor)
  - GitHub Search          (public code search)

All monitoring is passive — reads public data only.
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

sys.path.insert(0, '/opt/vhunt/modules')
sys.path.insert(0, '/opt/vhunt/core')

from intel_scanner import (
    search_breachdirectory_domain, search_projectdiscovery_creds,
    search_intelx, search_paste_sites, run_trufflehog_github,
    github_search_code, mask_secret, hash_secret,
    send_telegram_alert, shannon_entropy, GITHUB_HEADERS
)

logger = logging.getLogger(__name__)

DB_PATH = '/opt/vhunt/data/vhunt.db'

def get_db():
    import sqlite3 as _sq3, time as _t
    for _attempt in range(5):
        try:
            conn = _sq3.connect('/opt/vhunt/data/vhunt.db', timeout=60)
            conn.row_factory = _sq3.Row
            conn.execute('PRAGMA journal_mode=WAL')
            conn.execute('PRAGMA busy_timeout=10000')
            return conn
        except _sq3.OperationalError:
            _t.sleep(2 * (_attempt + 1))
    conn = _sq3.connect('/opt/vhunt/data/vhunt.db', timeout=120)
    conn.row_factory = _sq3.Row
    return conn


# ── Email:password pattern for paste scraping ─────────────────────────
EMAIL_PASS_PATTERN = re.compile(
    r'([a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,})'
    r'[:\s|,;]+([^\s\n\r]{6,128})',
    re.IGNORECASE
)

EXECUTIVE_PATTERNS = re.compile(
    r'(ceo|cto|ciso|cfo|coo|vp\.|director|admin|root|'
    r'sysadmin|devops|security|infosec)@',
    re.IGNORECASE
)

SERVICE_PATTERNS = re.compile(
    r'(deploy|ci|cd|jenkins|gitlab|github|aws|azure|gcp|'
    r'service|bot|noreply|no-reply|api|system)@',
    re.IGNORECASE
)


# ── DB Init ───────────────────────────────────────────────────────────

def init_tables():
    conn = get_db()
    try:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS credential_leaks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                org_name TEXT,
                email TEXT NOT NULL,
                password_hash TEXT,
                password_preview TEXT,
                source TEXT,
                source_url TEXT,
                breach_name TEXT,
                tool_source TEXT,
                found_at TEXT DEFAULT (datetime('now')),
                severity TEXT DEFAULT 'MEDIUM',
                status TEXT DEFAULT 'new',
                notified INTEGER DEFAULT 0,
                false_positive INTEGER DEFAULT 0,
                notes TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_cl_org
                ON credential_leaks(org_name);
            CREATE INDEX IF NOT EXISTS idx_cl_email
                ON credential_leaks(email);
            CREATE INDEX IF NOT EXISTS idx_cl_found
                ON credential_leaks(found_at);
            CREATE INDEX IF NOT EXISTS idx_cl_status
                ON credential_leaks(status);
        """)
        conn.commit()
        logger.info('[CredLeak] Tables initialized')
    except Exception as e:
        logger.error(f'[CredLeak] Table init error: {e}')
    finally:
        conn.close()


# ── Severity Scoring ──────────────────────────────────────────────────

def score_severity(email: str, password: str,
                    source: str = '') -> str:
    """Score credential severity based on email role and context."""
    if EXECUTIVE_PATTERNS.search(email):
        return 'CRITICAL'
    if SERVICE_PATTERNS.search(email):
        return 'HIGH'
    # High entropy password = likely still valid
    if password and shannon_entropy(password) > 4.0 and len(password) > 12:
        return 'HIGH'
    if 'stealer' in source.lower() or 'projectdiscovery' in source.lower():
        return 'HIGH'   # stealer logs = recent, likely valid
    return 'MEDIUM'


# ── Dedup Helper ──────────────────────────────────────────────────────

def _already_seen(conn, email: str, password_hash: str) -> bool:
    row = conn.execute(
        'SELECT id FROM credential_leaks WHERE email=? AND password_hash=?',
        (email.lower(), password_hash)
    ).fetchone()
    return row is not None


def _store_leak(conn, org_name: str, email: str,
                password_raw: str, source: str,
                source_url: str = '', breach_name: str = '',
                tool_source: str = '') -> bool:
    """Store a credential leak. Returns True if new."""
    email = email.lower().strip()
    ph = hash_secret(password_raw) if password_raw else ''
    preview = mask_secret(password_raw) if password_raw else ''

    if _already_seen(conn, email, ph):
        return False

    severity = score_severity(email, password_raw, source)
    conn.execute("""
        INSERT INTO credential_leaks
        (org_name, email, password_hash, password_preview,
         source, source_url, breach_name, tool_source,
         found_at, severity, status, notified)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, datetime('now'), ?, 'new', 0)
    """, (org_name, email, ph, preview, source,
          source_url, breach_name, tool_source, severity))
    return True


# ── Source 1: BreachDirectory ─────────────────────────────────────────

def scan_breachdirectory(org_name: str, domain: str) -> int:
    """Query BreachDirectory for leaked credentials for a domain."""
    logger.info(f'[CredLeak] BreachDirectory scan: {domain}')
    leaks = search_breachdirectory_domain(domain)
    if not leaks:
        return 0

    conn = get_db()
    new_count = 0
    try:
        for leak in leaks:
            email = leak.get('email', '')
            if not email or f'@{domain}' not in email.lower():
                continue
            pw_hash = leak.get('password_hash', leak.get('sha1', ''))
            sources = leak.get('sources', [])
            breach = ', '.join(sources) if sources else 'BreachDirectory'
            if _store_leak(conn, org_name, email, pw_hash,
                           'breachdirectory', '', breach, 'BreachDirectory'):
                new_count += 1
        conn.commit()
    finally:
        conn.close()

    logger.info(f'[CredLeak] BreachDirectory: +{new_count} new leaks for {domain}')
    return new_count


# ── Source 2: ProjectDiscovery ────────────────────────────────────────

def scan_projectdiscovery(org_name: str, domain: str) -> int:
    """Query ProjectDiscovery stealer log cross-reference."""
    logger.info(f'[CredLeak] ProjectDiscovery scan: {domain}')
    results = search_projectdiscovery_creds(domain)
    if not results:
        return 0

    conn = get_db()
    new_count = 0
    try:
        for item in results:
            email = item.get('email', '')
            if not email:
                continue
            pw = item.get('password', '')
            if _store_leak(conn, org_name, email, pw,
                           'stealer_log', '', 'ProjectDiscovery',
                           'ProjectDiscovery'):
                new_count += 1
        conn.commit()
    finally:
        conn.close()

    logger.info(f'[CredLeak] ProjectDiscovery: +{new_count} new for {domain}')
    return new_count


# ── Source 3: IntelX ──────────────────────────────────────────────────

def scan_intelx(org_name: str, domain: str) -> int:
    """Search IntelX dark web + paste for domain credentials."""
    logger.info(f'[CredLeak] IntelX scan: {domain}')
    records = search_intelx(f'@{domain}', max_results=30)
    if not records:
        return 0

    conn = get_db()
    new_count = 0
    try:
        for rec in records:
            # Try to extract email:pass from record content/name
            name = rec.get('name', '')
            content_preview = rec.get('description', name)
            source_url = rec.get('systemid', '')

            matches = EMAIL_PASS_PATTERN.findall(content_preview)
            for email, password in matches:
                if domain.lower() not in email.lower():
                    continue
                if _store_leak(conn, org_name, email, password,
                               'intelx_dark_web', str(source_url),
                               '', 'IntelX'):
                    new_count += 1
        conn.commit()
    finally:
        conn.close()

    logger.info(f'[CredLeak] IntelX: +{new_count} new for {domain}')
    return new_count


# ── Source 4: Paste Sites (Tor) ───────────────────────────────────────

def scan_paste_sites(org_name: str, domain: str) -> int:
    """Scrape paste sites for domain credential combos via Tor."""
    logger.info(f'[CredLeak] Paste scan: {domain}')
    results = search_paste_sites(f'@{domain}', use_tor=True)
    if not results:
        return 0

    conn = get_db()
    new_count = 0
    try:
        for item in results:
            text = item.get('preview', '')
            url  = item.get('url', '')
            matches = EMAIL_PASS_PATTERN.findall(text)
            for email, password in matches:
                if domain.lower() not in email.lower():
                    continue
                if _store_leak(conn, org_name, email, password,
                               'paste_site', url, '', 'PasteScraper'):
                    new_count += 1
        conn.commit()
    finally:
        conn.close()

    logger.info(f'[CredLeak] Paste: +{new_count} new for {domain}')
    return new_count


# ── Source 5: TruffleHog GitHub ───────────────────────────────────────

def scan_trufflehog(org_name: str, github_org: str) -> int:
    """Run TruffleHog against a GitHub org's public repos."""
    if not github_org:
        return 0
    logger.info(f'[CredLeak] TruffleHog scan: {github_org}')
    findings = run_trufflehog_github(org=github_org)
    if not findings:
        return 0

    conn = get_db()
    new_count = 0
    try:
        for f in findings:
            raw = f.get('Raw', f.get('raw', ''))
            det = f.get('DetectorName', f.get('detector_name', 'unknown'))
            repo = f.get('SourceMetadata', {}).get('Data', {})
            repo_name = repo.get('Github', {}).get('repository', '')
            commit = repo.get('Github', {}).get('commit', '')
            source_url = f'https://github.com/{github_org}/{repo_name}/commit/{commit}'

            # Extract email:pass pattern from raw if present
            matches = EMAIL_PASS_PATTERN.findall(str(raw))
            if matches:
                for email, password in matches:
                    if _store_leak(conn, org_name, email, password,
                                   'github_trufflehog', source_url,
                                   f'TruffleHog/{det}', 'TruffleHog'):
                        new_count += 1
            else:
                # Store as generic leaked credential
                email = f'__secret__{det.lower()}@{org_name}'
                if _store_leak(conn, org_name, email, raw[:128],
                               'github_trufflehog', source_url,
                               f'TruffleHog/{det}', 'TruffleHog'):
                    new_count += 1
        conn.commit()
    finally:
        conn.close()

    logger.info(f'[CredLeak] TruffleHog: +{new_count} new for {github_org}')
    return new_count


# ── Source 6: GitHub Code Search ──────────────────────────────────────

def scan_github_code(org_name: str, domain: str,
                      github_org: str = None) -> int:
    """Search GitHub public code for domain email credentials."""
    import base64 as _b64, time as _t
    logger.info(f'[CredLeak] GitHub code search: {domain}')
    # Search for actual credential patterns in file content
    queries = [
        f'"{domain}" password filename:.env',
        f'"@{domain}" filename:credentials',
        f'"{domain}" login password language:python',
    ]
    conn = get_db()
    new_count = 0
    try:
        for q in queries:
            _t.sleep(2)
            items = github_search_code(q, org=github_org)
            for item in items[:5]:
                html_url = item.get('html_url', '')
                # Fetch actual file content
                try:
                    import requests as _req
                    rc = _req.get(
                        item.get('url', ''),
                        headers=GITHUB_HEADERS,
                        timeout=10
                    )
                    if rc.status_code != 200:
                        continue
                    fd = rc.json()
                    content = (
                        _b64.b64decode(fd['content']).decode('utf-8', 'ignore')
                        if fd.get('encoding') == 'base64'
                        else fd.get('content', '')
                    )
                except Exception:
                    content = item.get('path', '')

                matches = EMAIL_PASS_PATTERN.findall(content)
                for email, password in matches:
                    if domain.lower() not in email.lower():
                        continue
                    if len(password) < 4:
                        continue
                    if _store_leak(conn, org_name, email, password,
                                   'github_code_search', html_url,
                                   '', 'GitHubSearch'):
                        new_count += 1
        conn.commit()
    finally:
        conn.close()

    logger.info(f'[CredLeak] GitHub code: +{new_count} new for {domain}')
    return new_count


# ── Main Scan Orchestrator ────────────────────────────────────────────



def scan_leakcheck(org_name: str, domain: str) -> int:
    """
    LeakCheck.io public API — free, no key needed.
    Returns breach records for a domain from stealer logs and breach DBs.
    Rate limit: ~10 req/min.
    """
    import requests as _req, time as _t
    logger.info(f'[CredLeak] LeakCheck scan: {domain}')
    conn = get_db()
    new_count = 0

    try:
        _t.sleep(2)
        r = _req.get(
            f'https://leakcheck.io/api/public',
            params={'check': domain},
            headers={'User-Agent': 'VHunt-CTI/5.0'},
            timeout=15,
        )
        if r.status_code != 200:
            logger.debug(f'[CredLeak] LeakCheck HTTP {r.status_code}')
            return 0

        data = r.json()
        if not data.get('success'):
            return 0

        found = data.get('found', 0)
        sources = [s.get('name', '') for s in data.get('sources', [])]
        fields  = data.get('fields', [])

        logger.info(f'[CredLeak] LeakCheck: {found} records in {sources}')

        # LeakCheck free tier returns count + metadata but not actual records
        # Store as a summary finding so the UI shows the exposure
        if found > 0:
            # Store as a single summary record per source
            for source_name in sources:
                pseudo_email = f'[BREACH] {found} accounts @ {domain}'
                pseudo_pass  = f'Source: {source_name} | Fields: {", ".join(fields)}'
                if _store_leak(conn, org_name, pseudo_email, pseudo_pass,
                               'leakcheck', 'https://leakcheck.io',
                               source_name, 'LeakCheck'):
                    new_count += 1
        conn.commit()
    except Exception as e:
        logger.error(f'[CredLeak] LeakCheck error: {e}')
    finally:
        conn.close()

    logger.info(f'[CredLeak] LeakCheck: +{new_count} new for {domain}')
    return new_count


def scan_github_creds_content(org_name: str, domain: str) -> int:
    """
    Search GitHub for files containing @domain email:password patterns.
    Fetches actual file content — not just filenames.
    """
    import requests as _req, base64 as _b64, time as _t
    logger.info(f'[CredLeak] GitHub content scan: {domain}')
    conn = get_db()
    new_count = 0

    queries = [
        f'"{domain}" password filename:.env',
        f'"@{domain}" "password" language:text',
    ]

    try:
        for q in queries:
            _t.sleep(3)
            try:
                r = _req.get(
                    'https://api.github.com/search/code',
                    headers=GITHUB_HEADERS,
                    params={'q': q, 'per_page': 10},
                    timeout=15,
                )
                if r.status_code == 403:
                    logger.warning('[CredLeak] GitHub rate limit')
                    break
                if r.status_code != 200:
                    continue

                for item in r.json().get('items', []):
                    html_url = item.get('html_url', '')
                    try:
                        _t.sleep(1.5)
                        rc = _req.get(
                            item.get('url', ''),
                            headers=GITHUB_HEADERS,
                            timeout=10,
                        )
                        if rc.status_code != 200:
                            continue
                        fd = rc.json()
                        content = (
                            _b64.b64decode(fd['content']).decode('utf-8', 'ignore')
                            if fd.get('encoding') == 'base64'
                            else fd.get('content', '')
                        )
                    except Exception:
                        continue

                    pairs = EMAIL_PASS_PATTERN.findall(content)
                    for email, password in pairs:
                        if domain.lower() not in email.lower():
                            continue
                        if len(password) < 6:
                            continue
                        # Skip obvious placeholders
                        if any(t in password.lower() for t in
                               ['your', 'example', 'here', 'xxx', 'test', 'pass']):
                            continue
                        if _store_leak(conn, org_name, email, password,
                                       'github_content', html_url,
                                       '', 'GitHub'):
                            new_count += 1
            except Exception as e:
                logger.debug(f'[CredLeak] GitHub query error: {e}')

        conn.commit()
    except Exception as e:
        logger.error(f'[CredLeak] GitHub content error: {e}')
    finally:
        conn.close()

    logger.info(f'[CredLeak] GitHub content: +{new_count} new for {domain}')
    return new_count

def scan_sourcegraph_creds(org_name: str, domain: str) -> int:
    """
    Search Sourcegraph for credential files containing domain email:password pairs.
    Uses SSE stream API — no auth needed.
    """
    import json as _json, time as _t
    logger.info(f'[CredLeak] Sourcegraph scan: {domain}')
    conn = get_db()
    new_count = 0

    queries = [
        f'@{domain} password select:content patterntype:regexp file:\\.env',
        f'@{domain} secret_key select:content patterntype:regexp',
    ]

    try:
        for query in queries:
            _t.sleep(3)
            try:
                import requests as _req
                r = _req.get(
                    'https://sourcegraph.com/.api/search/stream',
                    params={'q': query + ' count:20', 'v': 'V3', 'display': 20},
                    headers={'Accept': 'text/event-stream', 'User-Agent': 'VHunt-CTI/5.0'},
                    timeout=20, stream=True,
                )
                if r.status_code != 200:
                    continue

                event_type = None
                for line in r.iter_lines(decode_unicode=True):
                    if not line:
                        continue
                    if line.startswith('event:'):
                        event_type = line[6:].strip()
                        continue
                    if not line.startswith('data:') or event_type != 'matches':
                        continue
                    try:
                        matches = _json.loads(line[5:].strip())
                        for match in matches:
                            if match.get('type') != 'content':
                                continue
                            repo = match.get('repository', '')
                            path = match.get('path', '')
                            url  = f'https://sourcegraph.com/{repo}/-/blob/{path}'
                            for chunk in match.get('chunkMatches', match.get('lineMatches', [])):
                                content = chunk.get('line', chunk.get('content', ''))
                                pairs = EMAIL_PASS_PATTERN.findall(content)
                                for email, password in pairs:
                                    if domain.lower() not in email.lower():
                                        continue
                                    if len(password) < 4:
                                        continue
                                    if _store_leak(conn, org_name, email, password,
                                                   'sourcegraph', url, '', 'Sourcegraph'):
                                        new_count += 1
                    except Exception:
                        pass
            except Exception as e:
                logger.debug(f'[CredLeak] Sourcegraph error: {e}')

        conn.commit()
    except Exception as e:
        logger.error(f'[CredLeak] Sourcegraph scan error: {e}')
    finally:
        conn.close()

    logger.info(f'[CredLeak] Sourcegraph: +{new_count} new for {domain}')
    return new_count

def run_scan_for_org(org: Dict) -> Dict:
    """
    Run all credential leak sources for one org profile.
    org dict: {name, domain, github_org (optional)}
    Returns summary dict.
    """
    import json as _json
    org_name   = org.get('name', org.get('org_name', 'unknown'))
    # org_profiles stores domains as JSON array e.g. '["openai.com"]'
    _domains_raw = org.get('domains', org.get('domain', '[]'))
    try:
        _domains_list = _json.loads(_domains_raw) if isinstance(_domains_raw, str) else _domains_raw
    except Exception:
        _domains_list = [_domains_raw] if _domains_raw else []
    domain     = _domains_list[0] if _domains_list else ''
    github_org = org.get('github_org', '')

    if not domain:
        return {'org': org_name, 'error': 'no domain configured'}

    summary = {
        'org': org_name, 'domain': domain,
        'scanned_at': datetime.now().isoformat(),
        'new_leaks': 0, 'sources': {}
    }

    # Run all sources
    sources = [
        ('LeakCheck',    lambda: scan_leakcheck(org_name, domain)),           # free, no key
        ('GitHub',       lambda: scan_github_creds_content(org_name, domain)), # content search
        ('Sourcegraph',  lambda: scan_sourcegraph_creds(org_name, domain)),    # code search
        ('PasteSites',   lambda: scan_paste_sites(org_name, domain)),          # via Tor
        # Requires API keys (add to .env to enable):
        # ('BreachDirectory', lambda: scan_breachdirectory(org_name, domain)),
        # ('ProjectDiscovery', lambda: scan_projectdiscovery(org_name, domain)),
        # ('IntelX',           lambda: scan_intelx(org_name, domain)),
    ]
    # TruffleHog disabled — hangs. Use: trufflehog github --org <org> --json

    for src_name, fn in sources:
        try:
            count = fn()
            summary['sources'][src_name] = count
            summary['new_leaks'] += count
        except Exception as e:
            logger.error(f'[CredLeak] {src_name} error for {org_name}: {e}')
            summary['sources'][src_name] = 0

    # Alert if new leaks found
    if summary['new_leaks'] > 0:
        _alert_new_leaks(org_name, domain, summary['new_leaks'])

    return summary


def run_scan_all_orgs() -> List[Dict]:
    """Scan all org profiles from the DB."""
    conn = get_db()
    try:
        orgs = conn.execute(
            'SELECT * FROM org_profiles'
        ).fetchall()
        orgs = [dict(o) for o in orgs]
    finally:
        conn.close()

    if not orgs:
        logger.info('[CredLeak] No org profiles configured')
        return []

    results = []
    for org in orgs:
        try:
            result = run_scan_for_org(org)
            results.append(result)
        except Exception as e:
            logger.error(f'[CredLeak] Scan error for {org}: {e}')
    return results


def _alert_new_leaks(org_name: str, domain: str, count: int):
    msg = (
        f'🔑 *CREDENTIAL LEAKS DETECTED*\n\n'
        f'Org: `{org_name}`\n'
        f'Domain: `{domain}`\n'
        f'New leaks: `{count}`\n'
        f'Time: {datetime.now().strftime("%Y-%m-%d %H:%M:%S UTC")}\n\n'
        f'_View: VHunt → Credential Leaks_'
    )
    threading.Thread(target=send_telegram_alert, args=(msg,), daemon=True).start()


# ── Query Functions ───────────────────────────────────────────────────

def get_stats() -> Dict:
    conn = get_db()
    try:
        total    = conn.execute('SELECT COUNT(*) FROM credential_leaks').fetchone()[0]
        new      = conn.execute("SELECT COUNT(*) FROM credential_leaks WHERE status='new'").fetchone()[0]
        critical = conn.execute("SELECT COUNT(*) FROM credential_leaks WHERE severity='CRITICAL'").fetchone()[0]
        high     = conn.execute("SELECT COUNT(*) FROM credential_leaks WHERE severity='HIGH'").fetchone()[0]
        today    = conn.execute(
            "SELECT COUNT(*) FROM credential_leaks WHERE found_at > date('now')"
        ).fetchone()[0]
        by_source = conn.execute("""
            SELECT source, COUNT(*) as cnt
            FROM credential_leaks
            GROUP BY source ORDER BY cnt DESC
        """).fetchall()
        by_org = conn.execute("""
            SELECT org_name, COUNT(*) as cnt
            FROM credential_leaks
            GROUP BY org_name ORDER BY cnt DESC LIMIT 10
        """).fetchall()
        return {
            'total': total, 'new': new, 'critical': critical,
            'high': high, 'today': today,
            'by_source': [dict(r) for r in by_source],
            'by_org': [dict(r) for r in by_org]
        }
    finally:
        conn.close()


def get_leaks(org_name: str = None, severity: str = None,
               status: str = None, limit: int = 200) -> List[Dict]:
    conn = get_db()
    try:
        q = 'SELECT * FROM credential_leaks WHERE 1=1'
        params = []
        if org_name:
            q += ' AND org_name=?'; params.append(org_name)
        if severity:
            q += ' AND severity=?'; params.append(severity)
        if status:
            q += ' AND status=?'; params.append(status)
        q += ' ORDER BY found_at DESC LIMIT ?'; params.append(limit)
        rows = conn.execute(q, params).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def update_leak_status(leak_id: int, status: str) -> bool:
    conn = get_db()
    try:
        conn.execute(
            'UPDATE credential_leaks SET status=? WHERE id=?',
            (status, leak_id)
        )
        conn.commit()
        return True
    except Exception:
        return False
    finally:
        conn.close()


def mark_false_positive(leak_id: int) -> bool:
    conn = get_db()
    try:
        conn.execute(
            'UPDATE credential_leaks SET false_positive=1, status="false_positive" WHERE id=?',
            (leak_id,)
        )
        conn.commit()
        return True
    except Exception:
        return False
    finally:
        conn.close()
