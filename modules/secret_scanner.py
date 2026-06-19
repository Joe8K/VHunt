"""
VHunt Exposed Secret Scanner
==============================
File: /opt/vhunt/modules/secret_scanner.py

Scans for exposed API keys, tokens, and credentials belonging
to monitored organizations across:
  - TruffleHog    (800+ vendor detectors, GitHub orgs/repos)
  - Gitleaks      (Git history scanning)
  - Aqua Trivy    (IaC, Dockerfile, K8s, filesystem secrets)
  - GitHub Search (public code + Gist search)
  - IntelX        (dark web + paste sites)
  - Tor paste     (scraper via existing Tor connection)

26 secret type patterns with Shannon entropy detection.
Org attribution by domain, email, repo owner, commit author.
"""

import os
import re
import sys
import json
import time
import shutil
import hashlib
import logging
import tempfile
import threading
from datetime import datetime
from typing import Dict, List, Optional, Tuple

import requests

sys.path.insert(0, '/opt/vhunt/modules')
sys.path.insert(0, '/opt/vhunt/core')

from intel_scanner import (
    run_trufflehog_github, run_gitleaks, run_trivy_secrets,
    github_search_code, github_search_repos, github_search_gists,
    clone_repo_temp, cleanup_temp, search_intelx, search_paste_sites,
    mask_secret, hash_secret, severity_from_type,
    shannon_entropy, is_high_entropy,
    send_telegram_alert, GITHUB_HEADERS, _rate_limit
)

logger = logging.getLogger(__name__)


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


# ═══════════════════════════════════════════════════════════════════════
# SECRET PATTERNS — 26 Types
# ═══════════════════════════════════════════════════════════════════════

SECRET_PATTERNS: Dict[str, Dict] = {

    # Cloud — AWS
    'aws_access_key': {
        'pattern': re.compile(r'(AKIA[A-Z0-9]{16})', re.IGNORECASE),
        'context': re.compile(r'aws|amazon|access.?key', re.IGNORECASE),
        'severity': 'CRITICAL',
        'description': 'AWS Access Key ID'
    },
    'aws_secret_key': {
        'pattern': re.compile(
            r'(?:aws.?secret|secret.?access.?key)["\s:=]+([A-Za-z0-9/+]{40})',
            re.IGNORECASE
        ),
        'severity': 'CRITICAL',
        'description': 'AWS Secret Access Key'
    },

    # Cloud — GCP
    'gcp_api_key': {
        'pattern': re.compile(r'(AIza[0-9A-Za-z\-_]{35})'),
        'severity': 'CRITICAL',
        'description': 'Google Cloud API Key'
    },
    'gcp_service_account': {
        'pattern': re.compile(
            r'"type":\s*"service_account".*?"private_key_id":\s*"([^"]{8,})"',
            re.DOTALL
        ),
        'severity': 'CRITICAL',
        'description': 'GCP Service Account Key'
    },

    # Cloud — Azure
    'azure_client_secret': {
        'pattern': re.compile(
            r'(?:client.?secret|azure.?secret)["\s:=]+([A-Za-z0-9~._\-]{32,})',
            re.IGNORECASE
        ),
        'severity': 'CRITICAL',
        'description': 'Azure Client Secret'
    },
    'azure_connection_string': {
        'pattern': re.compile(
            r'DefaultEndpointsProtocol=https;AccountName=([^;]+);AccountKey=([^;]+)',
            re.IGNORECASE
        ),
        'severity': 'CRITICAL',
        'description': 'Azure Storage Connection String'
    },

    # AI Providers
    'openai_key': {
        'pattern': re.compile(r'(sk-[a-zA-Z0-9]{20}T3BlbkFJ[a-zA-Z0-9]{20}|sk-[a-zA-Z0-9]{48})'),
        'severity': 'CRITICAL',
        'description': 'OpenAI API Key'
    },
    'anthropic_key': {
        'pattern': re.compile(r'(sk-ant-[a-zA-Z0-9\-_]{90,})'),
        'severity': 'CRITICAL',
        'description': 'Anthropic API Key'
    },
    'huggingface_token': {
        'pattern': re.compile(r'(hf_[a-zA-Z0-9]{34})'),
        'severity': 'HIGH',
        'description': 'HuggingFace Token'
    },
    'google_gemini': {
        'pattern': re.compile(r'(AIza[0-9A-Za-z\-_]{35})'),
        'severity': 'HIGH',
        'description': 'Google Gemini / AI Studio Key'
    },
    'mistral_key': {
        'pattern': re.compile(r'(?:mistral)["\s:=]+([a-zA-Z0-9]{32})', re.IGNORECASE),
        'severity': 'HIGH',
        'description': 'Mistral API Key'
    },

    # Source Control
    'github_token': {
        'pattern': re.compile(r'(gh[pousr]_[a-zA-Z0-9]{36,})'),
        'severity': 'HIGH',
        'description': 'GitHub Personal Access Token'
    },
    'github_app_token': {
        'pattern': re.compile(r'(ghs_[a-zA-Z0-9]{36})'),
        'severity': 'HIGH',
        'description': 'GitHub App Token'
    },
    'gitlab_token': {
        'pattern': re.compile(r'(glpat-[a-zA-Z0-9\-_]{20})'),
        'severity': 'HIGH',
        'description': 'GitLab Personal Access Token'
    },

    # Payment
    'stripe_live': {
        'pattern': re.compile(r'(sk_live_[a-zA-Z0-9]{24,})'),
        'severity': 'CRITICAL',
        'description': 'Stripe Live Secret Key'
    },
    'stripe_test': {
        'pattern': re.compile(r'(sk_test_[a-zA-Z0-9]{24,})'),
        'severity': 'MEDIUM',
        'description': 'Stripe Test Key'
    },

    # Communication
    'sendgrid_key': {
        'pattern': re.compile(r'(SG\.[a-zA-Z0-9\-_]{22}\.[a-zA-Z0-9\-_]{43})'),
        'severity': 'HIGH',
        'description': 'SendGrid API Key'
    },
    'twilio_key': {
        'pattern': re.compile(r'(SK[a-zA-Z0-9]{32})'),
        'context': re.compile(r'twilio', re.IGNORECASE),
        'severity': 'HIGH',
        'description': 'Twilio API Key'
    },
    'slack_token': {
        'pattern': re.compile(r'(xox[baprs]-[0-9]+-[0-9a-zA-Z\-]+)'),
        'severity': 'HIGH',
        'description': 'Slack Token'
    },
    'mailgun_key': {
        'pattern': re.compile(r'(key-[a-zA-Z0-9]{32})'),
        'context': re.compile(r'mailgun', re.IGNORECASE),
        'severity': 'MEDIUM',
        'description': 'Mailgun API Key'
    },

    # Monitoring / DevOps
    'datadog_key': {
        'pattern': re.compile(r'(?:dd(?:_api|_app))[_\-]?key["\s:=]+([a-zA-Z0-9]{32,40})', re.IGNORECASE),
        'severity': 'MEDIUM',
        'description': 'Datadog API/App Key'
    },
    'npm_token': {
        'pattern': re.compile(r'(npm_[a-zA-Z0-9]{36})'),
        'severity': 'MEDIUM',
        'description': 'NPM Access Token'
    },
    'terraform_token': {
        'pattern': re.compile(r'(?:terraform)["\s:=]+([a-zA-Z0-9\.]{14,})', re.IGNORECASE),
        'severity': 'HIGH',
        'description': 'Terraform Cloud Token'
    },
    'hashicorp_vault': {
        'pattern': re.compile(r'(hvs\.[a-zA-Z0-9]{24,})'),
        'severity': 'CRITICAL',
        'description': 'HashiCorp Vault Token'
    },

    # Private Keys
    'private_key_rsa': {
        'pattern': re.compile(r'-----BEGIN RSA PRIVATE KEY-----'),
        'severity': 'CRITICAL',
        'description': 'RSA Private Key'
    },
    'private_key_ec': {
        'pattern': re.compile(r'-----BEGIN EC PRIVATE KEY-----'),
        'severity': 'CRITICAL',
        'description': 'EC Private Key'
    },
    'private_key_openssh': {
        'pattern': re.compile(r'-----BEGIN OPENSSH PRIVATE KEY-----'),
        'severity': 'CRITICAL',
        'description': 'OpenSSH Private Key'
    },

    # Database URLs
    'database_url': {
        'pattern': re.compile(
            r'((?:postgresql|mysql|mongodb|redis|mssql)://[^:\s]+:[^@\s]+@[^\s"\']+)',
            re.IGNORECASE
        ),
        'severity': 'CRITICAL',
        'description': 'Database Connection String with Credentials'
    },
}

# High-entropy string context patterns (catch generic secrets)
HIGH_ENTROPY_CONTEXT = re.compile(
    r'(?:password|secret|token|key|api_key|access_key|'
    r'private_key|credential|auth|passwd|pwd)'
    r'["\s:=]+([A-Za-z0-9+/=_\-\.]{20,})',
    re.IGNORECASE
)


# ═══════════════════════════════════════════════════════════════════════
# DB INIT
# ═══════════════════════════════════════════════════════════════════════

def init_tables():
    conn = get_db()
    try:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS exposed_secrets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                secret_type TEXT NOT NULL,
                secret_description TEXT,
                partial_value TEXT,
                full_hash TEXT,
                source_url TEXT,
                source_type TEXT,
                org_name TEXT,
                github_repo TEXT,
                github_user TEXT,
                github_commit TEXT,
                github_file TEXT,
                tool_detected_by TEXT,
                trivy_rule_id TEXT,
                gitleaks_rule_id TEXT,
                trufflehog_detector TEXT,
                found_at TEXT DEFAULT (datetime('now')),
                severity TEXT DEFAULT 'HIGH',
                status TEXT DEFAULT 'new',
                notified INTEGER DEFAULT 0,
                false_positive INTEGER DEFAULT 0,
                notes TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_es_org
                ON exposed_secrets(org_name);
            CREATE INDEX IF NOT EXISTS idx_es_type
                ON exposed_secrets(secret_type);
            CREATE INDEX IF NOT EXISTS idx_es_found
                ON exposed_secrets(found_at);
            CREATE INDEX IF NOT EXISTS idx_es_hash
                ON exposed_secrets(full_hash);
            CREATE INDEX IF NOT EXISTS idx_es_status
                ON exposed_secrets(status);
        """)
        conn.commit()
        logger.info('[SecretScanner] Tables initialized')
    except Exception as e:
        logger.error(f'[SecretScanner] Table init error: {e}')
    finally:
        conn.close()


# ═══════════════════════════════════════════════════════════════════════
# PATTERN SCANNER — runs all 26 patterns against text
# ═══════════════════════════════════════════════════════════════════════

def scan_text(text: str,
              context_hint: str = '') -> List[Dict]:
    """
    Scan text with all 26 secret patterns + entropy detection.
    Returns list of {secret_type, value, severity, description} dicts.
    """
    findings = []
    seen_hashes = set()

    for secret_type, spec in SECRET_PATTERNS.items():
        pattern = spec['pattern']
        context_pat = spec.get('context')

        # If context pattern defined, only match when context present
        if context_pat and not context_pat.search(text + ' ' + context_hint):
            continue

        for match in pattern.finditer(text):
            value = match.group(1) if match.lastindex else match.group(0)
            value = value.strip()
            if len(value) < 8:
                continue

            h = hash_secret(value)
            if h in seen_hashes:
                continue
            seen_hashes.add(h)

            findings.append({
                'secret_type': secret_type,
                'description': spec['description'],
                'value': value,
                'partial': mask_secret(value),
                'hash': h,
                'severity': spec.get('severity', severity_from_type(secret_type)),
                'entropy': shannon_entropy(value)
            })

    # High-entropy generic secrets
    for match in HIGH_ENTROPY_CONTEXT.finditer(text):
        value = match.group(1).strip()
        if len(value) < 20:
            continue
        if not is_high_entropy(value):
            continue
        h = hash_secret(value)
        if h in seen_hashes:
            continue
        seen_hashes.add(h)
        findings.append({
            'secret_type': 'high_entropy_secret',
            'description': 'High-Entropy Secret (Generic)',
            'value': value,
            'partial': mask_secret(value),
            'hash': h,
            'severity': 'MEDIUM',
            'entropy': shannon_entropy(value)
        })

    return findings


# ═══════════════════════════════════════════════════════════════════════
# DEDUP + STORE
# ═══════════════════════════════════════════════════════════════════════

def _already_stored(conn, full_hash: str) -> bool:
    return conn.execute(
        'SELECT id FROM exposed_secrets WHERE full_hash=?',
        (full_hash,)
    ).fetchone() is not None


def _store_secret(conn, data: Dict) -> bool:
    """Store a secret finding. Returns True if new."""
    if _already_stored(conn, data.get('full_hash', '')):
        return False
    conn.execute("""
        INSERT INTO exposed_secrets
        (secret_type, secret_description, partial_value, full_hash,
         source_url, source_type, org_name, github_repo, github_user,
         github_commit, github_file, tool_detected_by, trivy_rule_id,
         gitleaks_rule_id, trufflehog_detector, found_at, severity, status)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,datetime('now'),?,'new')
    """, (
        data.get('secret_type', ''),
        data.get('description', ''),
        data.get('partial', ''),
        data.get('full_hash', ''),
        data.get('source_url', ''),
        data.get('source_type', ''),
        data.get('org_name', ''),
        data.get('github_repo', ''),
        data.get('github_user', ''),
        data.get('github_commit', ''),
        data.get('github_file', ''),
        data.get('tool', ''),
        data.get('trivy_rule_id', ''),
        data.get('gitleaks_rule_id', ''),
        data.get('trufflehog_detector', ''),
        data.get('severity', 'HIGH'),
    ))
    return True


# ═══════════════════════════════════════════════════════════════════════
# SOURCE 1 — TruffleHog (GitHub Org)
# ═══════════════════════════════════════════════════════════════════════

def scan_trufflehog(org_name: str,
                    github_org: str) -> int:
    """Run TruffleHog against a GitHub org's public repos."""
    if not github_org:
        return 0
    logger.info(f'[SecretScanner] TruffleHog: {github_org}')
    findings = run_trufflehog_github(org=github_org)

    conn = get_db()
    new_count = 0
    try:
        for f in findings:
            raw   = f.get('Raw', f.get('raw', ''))
            det   = f.get('DetectorName', 'unknown')
            meta  = f.get('SourceMetadata', {}).get('Data', {})
            gh    = meta.get('Github', {})
            repo  = gh.get('repository', '')
            commit = gh.get('commit', '')
            file_  = gh.get('file', '')
            url   = f'https://github.com/{github_org}/{repo}/blob/{commit}/{file_}'

            # Scan raw value with our patterns too
            text_findings = scan_text(str(raw), context_hint=det)
            if not text_findings:
                # Use TruffleHog's own classification
                text_findings = [{
                    'secret_type': f'trufflehog_{det.lower()}',
                    'description': f'TruffleHog: {det}',
                    'partial': mask_secret(str(raw)[:64]),
                    'full_hash': hash_secret(str(raw)),
                    'severity': 'HIGH',
                    'entropy': shannon_entropy(str(raw))
                }]

            for finding in text_findings:
                data = {
                    **finding,
                    'org_name': org_name,
                    'source_url': url,
                    'source_type': 'github_trufflehog',
                    'github_repo': repo,
                    'github_user': github_org,
                    'github_commit': commit,
                    'github_file': file_,
                    'tool': 'TruffleHog',
                    'trufflehog_detector': det,
                }
                if _store_secret(conn, data):
                    new_count += 1

        conn.commit()
    finally:
        conn.close()

    logger.info(f'[SecretScanner] TruffleHog: +{new_count} new for {github_org}')
    return new_count


# ═══════════════════════════════════════════════════════════════════════
# SOURCE 2 — Gitleaks (per repo)
# ═══════════════════════════════════════════════════════════════════════

def scan_gitleaks_repo(org_name: str,
                        repo_url: str,
                        repo_name: str = '',
                        github_user: str = '') -> int:
    """Clone repo and run Gitleaks on its history."""
    logger.info(f'[SecretScanner] Gitleaks: {repo_url}')
    tmp_path = clone_repo_temp(repo_url)
    if not tmp_path:
        return 0

    try:
        findings = run_gitleaks(tmp_path)
        conn = get_db()
        new_count = 0
        try:
            for f in findings:
                secret = f.get('Secret', '')
                rule   = f.get('RuleID', f.get('Description', 'unknown'))
                file_  = f.get('File', '')
                commit = f.get('Commit', '')
                url    = (f'https://github.com/{github_user}/{repo_name}'
                          f'/blob/{commit}/{file_}' if github_user else repo_url)

                text_findings = scan_text(secret, context_hint=rule)
                if not text_findings:
                    text_findings = [{
                        'secret_type': f'gitleaks_{rule.lower().replace(" ","_")}',
                        'description': f'Gitleaks: {rule}',
                        'partial': mask_secret(secret),
                        'full_hash': hash_secret(secret),
                        'severity': severity_from_type(rule),
                        'entropy': shannon_entropy(secret)
                    }]

                for finding in text_findings:
                    data = {
                        **finding,
                        'org_name': org_name,
                        'source_url': url,
                        'source_type': 'github_gitleaks',
                        'github_repo': repo_name,
                        'github_user': github_user,
                        'github_commit': commit,
                        'github_file': file_,
                        'tool': 'Gitleaks',
                        'gitleaks_rule_id': rule,
                    }
                    if _store_secret(conn, data):
                        new_count += 1
            conn.commit()
        finally:
            conn.close()
        return new_count
    finally:
        cleanup_temp(tmp_path)


def scan_gitleaks_org(org_name: str,
                       github_org: str,
                       max_repos: int = 10) -> int:
    """Run Gitleaks on top N public repos of a GitHub org."""
    if not github_org:
        return 0
    repos = github_search_repos(github_org, per_page=max_repos)
    total = 0
    for repo in repos[:max_repos]:
        clone_url = repo.get('clone_url', '')
        repo_name = repo.get('name', '')
        if clone_url:
            total += scan_gitleaks_repo(
                org_name, clone_url, repo_name, github_org
            )
    return total


# ═══════════════════════════════════════════════════════════════════════
# SOURCE 3 — Trivy (filesystem secret scan)
# ═══════════════════════════════════════════════════════════════════════

def scan_trivy_repo(org_name: str,
                    repo_url: str,
                    repo_name: str = '',
                    github_user: str = '') -> int:
    """Clone repo and run Trivy secret scan on its filesystem."""
    logger.info(f'[SecretScanner] Trivy: {repo_url}')
    tmp_path = clone_repo_temp(repo_url)
    if not tmp_path:
        return 0

    try:
        findings = run_trivy_secrets(tmp_path)
        conn = get_db()
        new_count = 0
        try:
            for f in findings:
                category  = f.get('Category', '')
                rule_id   = f.get('RuleID', '')
                title     = f.get('Title', rule_id)
                match_val = f.get('Match', '')
                file_     = f.get('_file', '')
                url = (f'https://github.com/{github_user}/{repo_name}'
                       f'/blob/main/{file_}' if github_user else repo_url)

                text_findings = scan_text(match_val, context_hint=title)
                if not text_findings:
                    text_findings = [{
                        'secret_type': f'trivy_{rule_id.lower()}',
                        'description': f'Trivy: {title}',
                        'partial': mask_secret(match_val[:64]),
                        'full_hash': hash_secret(match_val),
                        'severity': severity_from_type(category),
                        'entropy': shannon_entropy(match_val)
                    }]

                for finding in text_findings:
                    data = {
                        **finding,
                        'org_name': org_name,
                        'source_url': url,
                        'source_type': 'github_trivy',
                        'github_repo': repo_name,
                        'github_user': github_user,
                        'github_file': file_,
                        'tool': 'Trivy',
                        'trivy_rule_id': rule_id,
                    }
                    if _store_secret(conn, data):
                        new_count += 1
            conn.commit()
        finally:
            conn.close()
        return new_count
    finally:
        cleanup_temp(tmp_path)


# ═══════════════════════════════════════════════════════════════════════
# SOURCE 4 — GitHub Code Search
# ═══════════════════════════════════════════════════════════════════════

def scan_github_search(org_name: str,
                        domain: str,
                        github_org: str = None) -> int:
    """
    Search GitHub public code for secrets associated with a domain/org.
    """
    logger.info(f'[SecretScanner] GitHub search: {domain}')

    # High-signal search queries
    queries = []
    if domain:
        queries += [
            f'"{domain}" password filename:.env',
            f'"{domain}" secret_key',
            f'"{domain}" api_key',
            f'"{domain}" BEGIN PRIVATE KEY',
        ]
    if github_org:
        queries += [
            f'org:{github_org} filename:.env',
            f'org:{github_org} password filename:config',
            f'org:{github_org} PRIVATE KEY',
            f'org:{github_org} api_key',
        ]

    conn = get_db()
    new_count = 0
    try:
        seen_urls = set()
        for query in queries:
            _rate_limit('github', 2.0)
            items = github_search_code(query)
            for item in items:
                html_url   = item.get('html_url', '')
                repo       = item.get('repository', {})
                repo_name  = repo.get('full_name', '')
                owner      = repo.get('owner', {}).get('login', '')

                if html_url in seen_urls:
                    continue
                seen_urls.add(html_url)

                # Fetch raw file content for pattern scanning
                try:
                    import base64 as _b64
                    _rate_limit('github_raw', 1.5)
                    rc = requests.get(
                        item.get('url', ''),
                        headers=GITHUB_HEADERS, timeout=10
                    )
                    if rc.status_code == 200:
                        fd = rc.json()
                        file_content = (
                            _b64.b64decode(fd['content']).decode('utf-8','ignore')
                            if fd.get('encoding') == 'base64'
                            else fd.get('content', '')
                        )
                    else:
                        file_content = ''
                except Exception:
                    file_content = ''

                text_to_scan = file_content or item.get('name', '')
                findings = scan_text(text_to_scan, context_hint=query)

                for finding in findings:
                    # Loose attribution — secret in file is the signal,
                    # domain check was too strict and skipped valid finds

                    data = {
                        **finding,
                        'org_name': org_name,
                        'source_url': html_url,
                        'source_type': 'github_code_search',
                        'github_repo': repo_name,
                        'github_user': owner,
                        'tool': 'GitHubSearch',
                    }
                    if _store_secret(conn, data):
                        new_count += 1
        conn.commit()
    finally:
        conn.close()

    logger.info(f'[SecretScanner] GitHub search: +{new_count} for {domain}')
    return new_count


# ═══════════════════════════════════════════════════════════════════════
# SOURCE 5 — IntelX (dark web + paste)
# ═══════════════════════════════════════════════════════════════════════

def scan_intelx(org_name: str, domain: str) -> int:
    """Search IntelX for secrets associated with monitored domain."""
    logger.info(f'[SecretScanner] IntelX: {domain}')
    records = search_intelx(domain, max_results=20)
    if not records:
        return 0

    conn = get_db()
    new_count = 0
    try:
        for rec in records:
            content = rec.get('description', rec.get('name', ''))
            url     = str(rec.get('systemid', ''))
            findings = scan_text(content, context_hint=domain)
            for finding in findings:
                data = {
                    **finding,
                    'org_name': org_name,
                    'source_url': url,
                    'source_type': 'intelx_paste',
                    'tool': 'IntelX',
                }
                if _store_secret(conn, data):
                    new_count += 1
        conn.commit()
    finally:
        conn.close()

    logger.info(f'[SecretScanner] IntelX: +{new_count} for {domain}')
    return new_count


# ═══════════════════════════════════════════════════════════════════════
# SOURCE 6 — Paste Sites (Tor)
# ═══════════════════════════════════════════════════════════════════════

def scan_paste_sites(org_name: str, domain: str) -> int:
    """Scrape paste sites via Tor for secrets related to domain."""
    logger.info(f'[SecretScanner] Paste sites: {domain}')
    results = search_paste_sites(domain, use_tor=True)

    conn = get_db()
    new_count = 0
    try:
        for item in results:
            text = item.get('preview', '')
            url  = item.get('url', '')
            findings = scan_text(text, context_hint=domain)
            for finding in findings:
                data = {
                    **finding,
                    'org_name': org_name,
                    'source_url': url,
                    'source_type': 'paste_site',
                    'tool': 'PasteScraper',
                }
                if _store_secret(conn, data):
                    new_count += 1
        conn.commit()
    finally:
        conn.close()

    return new_count


# ═══════════════════════════════════════════════════════════════════════
# MAIN SCAN ORCHESTRATOR
# ═══════════════════════════════════════════════════════════════════════

def run_scan_for_org(org: Dict) -> Dict:
    """
    Run all secret scanners for one org profile.
    org: {name, domain, github_org}
    """
    import json as _json
    org_name   = org.get('name', org.get('org_name', 'unknown'))
    _d_raw     = org.get('domains', org.get('domain', '[]'))
    try:
        _d_list = _json.loads(_d_raw) if isinstance(_d_raw, str) else (_d_raw or [])
    except Exception:
        _d_list = [_d_raw] if _d_raw else []
    domain     = _d_list[0] if _d_list else ''
    # github_org: use explicit field or derive from domain (e.g. openai.com → openai)
    github_org = org.get('github_org', '')
    if not github_org and domain:
        github_org = domain.split('.')[0]  # openai.com → openai

    summary = {
        'org': org_name,
        'domain': domain,
        'github_org': github_org,
        'scanned_at': datetime.now().isoformat(),
        'new_secrets': 0,
        'sources': {}
    }

    sources = [
        ('IntelX',       lambda: scan_intelx(org_name, domain)),
        ('PasteSites',   lambda: scan_paste_sites(org_name, domain)),
        ('GitHubSearch', lambda: scan_github_search(
            org_name, domain, github_org)),
    ]

    # TruffleHog/Gitleaks disabled — hang on large orgs, use CLI manually
    # if github_org: sources += [('TruffleHog',...), ('Gitleaks',...)]

    for src_name, fn in sources:
        try:
            count = fn()
            summary['sources'][src_name] = count
            summary['new_secrets'] += count
        except Exception as e:
            logger.error(f'[SecretScanner] {src_name} error: {e}')
            summary['sources'][src_name] = 0

    if summary['new_secrets'] > 0:
        _alert_new_secrets(org_name, domain, summary['new_secrets'])

    return summary


def run_scan_all_orgs() -> List[Dict]:
    conn = get_db()
    try:
        orgs = [dict(r) for r in
                conn.execute('SELECT * FROM org_profiles').fetchall()]
    finally:
        conn.close()

    results = []
    for org in orgs:
        try:
            results.append(run_scan_for_org(org))
        except Exception as e:
            logger.error(f'[SecretScanner] Org error: {e}')
    return results


def _alert_new_secrets(org_name: str, domain: str, count: int):
    msg = (
        f'🔐 *EXPOSED SECRETS DETECTED*\n\n'
        f'Org: `{org_name}`\n'
        f'Domain: `{domain}`\n'
        f'New secrets: `{count}`\n'
        f'Time: {datetime.now().strftime("%Y-%m-%d %H:%M:%S UTC")}\n\n'
        f'_View: VHunt → Secret Scanner_'
    )
    threading.Thread(target=send_telegram_alert, args=(msg,), daemon=True).start()


# ═══════════════════════════════════════════════════════════════════════
# QUERY FUNCTIONS
# ═══════════════════════════════════════════════════════════════════════

def get_stats() -> Dict:
    conn = get_db()
    try:
        total    = conn.execute('SELECT COUNT(*) FROM exposed_secrets').fetchone()[0]
        new      = conn.execute("SELECT COUNT(*) FROM exposed_secrets WHERE status='new'").fetchone()[0]
        critical = conn.execute("SELECT COUNT(*) FROM exposed_secrets WHERE severity='CRITICAL'").fetchone()[0]
        high     = conn.execute("SELECT COUNT(*) FROM exposed_secrets WHERE severity='HIGH'").fetchone()[0]
        today    = conn.execute(
            "SELECT COUNT(*) FROM exposed_secrets WHERE found_at > date('now')"
        ).fetchone()[0]
        by_type = conn.execute("""
            SELECT secret_type, COUNT(*) as cnt
            FROM exposed_secrets
            GROUP BY secret_type ORDER BY cnt DESC LIMIT 10
        """).fetchall()
        by_tool = conn.execute("""
            SELECT tool_detected_by, COUNT(*) as cnt
            FROM exposed_secrets
            GROUP BY tool_detected_by ORDER BY cnt DESC
        """).fetchall()
        return {
            'total': total, 'new': new, 'critical': critical,
            'high': high, 'today': today,
            'by_type': [dict(r) for r in by_type],
            'by_tool': [dict(r) for r in by_tool]
        }
    finally:
        conn.close()


def get_secrets(org_name: str = None, severity: str = None,
                 secret_type: str = None,
                 status: str = None, limit: int = 200) -> List[Dict]:
    conn = get_db()
    try:
        q = 'SELECT * FROM exposed_secrets WHERE false_positive=0'
        params = []
        if org_name:
            q += ' AND org_name=?'; params.append(org_name)
        if severity:
            q += ' AND severity=?'; params.append(severity)
        if secret_type:
            q += ' AND secret_type=?'; params.append(secret_type)
        if status:
            q += ' AND status=?'; params.append(status)
        q += ' ORDER BY found_at DESC LIMIT ?'; params.append(limit)
        return [dict(r) for r in conn.execute(q, params).fetchall()]
    finally:
        conn.close()


def update_secret_status(secret_id: int, status: str) -> bool:
    conn = get_db()
    try:
        conn.execute(
            'UPDATE exposed_secrets SET status=? WHERE id=?',
            (status, secret_id)
        )
        conn.commit()
        return True
    except Exception:
        return False
    finally:
        conn.close()


def mark_false_positive(secret_id: int) -> bool:
    conn = get_db()
    try:
        conn.execute(
            'UPDATE exposed_secrets SET false_positive=1, status="false_positive" WHERE id=?',
            (secret_id,)
        )
        conn.commit()
        return True
    except Exception:
        return False
    finally:
        conn.close()


def get_pattern_list() -> List[Dict]:
    """Return all 26 secret patterns for the UI."""
    return [
        {
            'id': k,
            'description': v['description'],
            'severity': v.get('severity', 'HIGH'),
            'has_context': 'context' in v
        }
        for k, v in SECRET_PATTERNS.items()
    ]
