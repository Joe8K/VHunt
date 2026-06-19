"""
V Hunt — Vulnerability Assessment Engine (Feature 18)
Tiers 1-4: Network scanning, web app analysis, CVE correlation,
RBVM, SCA, secret scanning, attack path mapping, AI remediation
"""

import sqlite3
import json
import re
import os
import socket
import ssl
import hashlib
import subprocess
import asyncio
import ipaddress
from datetime import datetime, timedelta
from typing import Optional
from pathlib import Path

# ── DB path ──────────────────────────────────────────────────────────────────
DB_PATH = os.path.join(os.path.dirname(__file__), '..', 'data', 'vhunt.db')

def get_db():
    import time as _vt
    for _att in range(5):
        try:
            db = sqlite3.connect(DB_PATH, timeout=120)
            db.execute('PRAGMA journal_mode=WAL')
            db.execute('PRAGMA busy_timeout=60000')
            db.execute('PRAGMA synchronous=NORMAL')
            db.row_factory = sqlite3.Row
            return db
        except Exception:
            _vt.sleep(2 * (_att + 1))
    db = sqlite3.connect(DB_PATH, timeout=120)
    db.row_factory = sqlite3.Row
    return db

# ── Schema init ───────────────────────────────────────────────────────────────
def init_va_schema():
    db = get_db()
    db.executescript("""
        CREATE TABLE IF NOT EXISTS va_scans (
            scan_id     INTEGER PRIMARY KEY AUTOINCREMENT,
            target      TEXT NOT NULL,
            scan_type   TEXT DEFAULT 'full',
            profile     TEXT DEFAULT 'standard',
            status      TEXT DEFAULT 'pending',
            findings_count INTEGER DEFAULT 0,
            critical_count INTEGER DEFAULT 0,
            high_count  INTEGER DEFAULT 0,
            started_at  TEXT,
            finished_at TEXT,
            error       TEXT
        );

        CREATE TABLE IF NOT EXISTS va_findings (
            finding_id   INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id      INTEGER,
            host         TEXT,
            port         INTEGER,
            protocol     TEXT,
            service      TEXT,
            version      TEXT,
            cve_id       TEXT,
            severity     TEXT,
            cvss4_score  REAL DEFAULT 0.0,
            epss_score   REAL DEFAULT 0.0,
            epss_percentile REAL DEFAULT 0.0,
            title        TEXT,
            description  TEXT,
            remediation  TEXT,
            ai_fix       TEXT,
            ai_validated INTEGER DEFAULT 0,
            exploit_available INTEGER DEFAULT 0,
            in_wild      INTEGER DEFAULT 0,
            compliance_frameworks TEXT,
            patch_gap    TEXT,
            evidence     TEXT,
            created_at   TEXT DEFAULT (datetime('now')),
            FOREIGN KEY(scan_id) REFERENCES va_scans(scan_id)
        );

        CREATE TABLE IF NOT EXISTS va_assets (
            asset_id     INTEGER PRIMARY KEY AUTOINCREMENT,
            ip           TEXT,
            hostname     TEXT,
            os           TEXT,
            os_version   TEXT,
            open_ports   TEXT,
            services     TEXT,
            risk_score   REAL DEFAULT 0.0,
            asset_type   TEXT DEFAULT 'unknown',
            last_seen    TEXT DEFAULT (datetime('now')),
            scan_id      INTEGER
        );

        CREATE TABLE IF NOT EXISTS va_compliance (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            finding_id   INTEGER,
            framework    TEXT,
            control_id   TEXT,
            control_name TEXT,
            status       TEXT DEFAULT 'FAIL',
            FOREIGN KEY(finding_id) REFERENCES va_findings(finding_id)
        );

        CREATE TABLE IF NOT EXISTS va_sca_results (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id      INTEGER,
            file_path    TEXT,
            package_name TEXT,
            version      TEXT,
            cve_id       TEXT,
            severity     TEXT,
            fixed_version TEXT,
            created_at   TEXT DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS va_secrets (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id      INTEGER,
            file_path    TEXT,
            line_number  INTEGER,
            secret_type  TEXT,
            masked_value TEXT,
            severity     TEXT DEFAULT 'HIGH',
            created_at   TEXT DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS va_attack_paths (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id      INTEGER,
            path_json    TEXT,
            risk_score   REAL DEFAULT 0.0,
            description  TEXT,
            created_at   TEXT DEFAULT (datetime('now'))
        );
    """)
    db.commit()
    db.close()

# ─────────────────────────────────────────────────────────────────────────────
# TIER 1 — NETWORK PORT SCANNER
# ─────────────────────────────────────────────────────────────────────────────

COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
    993, 995, 1723, 3306, 3389, 5900, 8080, 8443, 8888,
    27017, 5432, 6379, 9200, 9300, 11211, 2375, 2376,
    4444, 4445, 5000, 5001, 8000, 8008, 8081, 9090, 9091
]

SERVICE_BANNERS = {
    21: 'ftp', 22: 'ssh', 23: 'telnet', 25: 'smtp',
    53: 'dns', 80: 'http', 110: 'pop3', 143: 'imap',
    443: 'https', 445: 'smb', 993: 'imaps', 995: 'pop3s',
    3306: 'mysql', 3389: 'rdp', 5432: 'postgresql',
    5900: 'vnc', 6379: 'redis', 8080: 'http-alt',
    8443: 'https-alt', 9200: 'elasticsearch',
    27017: 'mongodb', 11211: 'memcached',
    2375: 'docker', 2376: 'docker-tls'
}

HIGH_RISK_PORTS = {
    23: 'Telnet - plaintext protocol',
    445: 'SMB - ransomware vector (EternalBlue)',
    3389: 'RDP - brute force / BlueKeep target',
    5900: 'VNC - often unauthenticated',
    6379: 'Redis - commonly exposed without auth',
    9200: 'Elasticsearch - unauthenticated data exposure',
    27017: 'MongoDB - unauthenticated data exposure',
    11211: 'Memcached - DDoS amplification vector',
    2375: 'Docker API - container escape risk',
    4444: 'Metasploit default listener'
}

def scan_port(host: str, port: int, timeout: float = 1.0) -> dict:
    """Check if a port is open and grab banner if possible."""
    result = {'port': port, 'open': False, 'service': SERVICE_BANNERS.get(port, 'unknown'), 'banner': '', 'version': ''}
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        conn = sock.connect_ex((host, port))
        if conn == 0:
            result['open'] = True
            # Try banner grab
            try:
                if port == 443 or port == 8443:
                    ctx = ssl.create_default_context()
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                    with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                        cert = ssock.getpeercert()
                        if cert:
                            result['banner'] = f"TLS cert: {cert.get('subject', '')}"
                else:
                    sock.settimeout(2.0)
                    banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
                    result['banner'] = banner[:200] if banner else ''
                    # Extract version hints
                    ver_match = re.search(r'([\w\-]+)[/ ]([\d\.]+)', banner)
                    if ver_match:
                        result['version'] = f"{ver_match.group(1)} {ver_match.group(2)}"
            except Exception:
                pass
        sock.close()
    except Exception:
        pass
    return result

def resolve_host(target: str) -> tuple:
    """Resolve hostname to IP, return (ip, hostname)."""
    try:
        ipaddress.ip_address(target)
        try:
            hostname = socket.gethostbyaddr(target)[0]
        except Exception:
            hostname = target
        return target, hostname
    except ValueError:
        try:
            ip = socket.gethostbyname(target)
            return ip, target
        except Exception:
            return None, target

def detect_os(open_ports: list, banners: dict) -> str:
    """Heuristic OS detection from open ports and banners."""
    ports_set = set(open_ports)
    all_banners = ' '.join(banners.values()).lower()

    if 'windows' in all_banners or 'microsoft' in all_banners:
        return 'Windows'
    if 'ubuntu' in all_banners or 'debian' in all_banners:
        return 'Linux (Debian/Ubuntu)'
    if 'centos' in all_banners or 'rhel' in all_banners or 'fedora' in all_banners:
        return 'Linux (RHEL/CentOS)'
    if 'freebsd' in all_banners or 'openbsd' in all_banners:
        return 'BSD'

    # Port fingerprinting
    if {135, 139, 445, 3389}.intersection(ports_set):
        return 'Windows (likely)'
    if {22, 80}.intersection(ports_set) and not {135, 3389}.intersection(ports_set):
        return 'Linux (likely)'
    if 548 in ports_set:  # AFP
        return 'macOS (likely)'

    return 'Unknown'

def scan_network_target(target: str, ports: list = None, timeout: float = 1.0) -> dict:
    """Full network scan of a single target."""
    if ports is None:
        ports = COMMON_PORTS

    ip, hostname = resolve_host(target)
    if not ip:
        return {'error': f'Could not resolve {target}', 'target': target}

    open_ports = []
    banners = {}
    services = {}

    for port in ports:
        result = scan_port(ip, port, timeout)
        if result['open']:
            open_ports.append(port)
            if result['banner']:
                banners[port] = result['banner']
            services[port] = {
                'service': result['service'],
                'banner':  result['banner'],
                'version': result['version']
            }

    os_detected = detect_os(open_ports, banners)

    high_risk = []
    for port in open_ports:
        if port in HIGH_RISK_PORTS:
            high_risk.append({'port': port, 'reason': HIGH_RISK_PORTS[port]})

    return {
        'ip':         ip,
        'hostname':   hostname,
        'open_ports': open_ports,
        'services':   services,
        'os':         os_detected,
        'high_risk':  high_risk,
        'banners':    banners
    }

# ─────────────────────────────────────────────────────────────────────────────
# TIER 1 — WEB APPLICATION SCANNER
# ─────────────────────────────────────────────────────────────────────────────

SECURITY_HEADERS = [
    'Strict-Transport-Security',
    'Content-Security-Policy',
    'X-Frame-Options',
    'X-Content-Type-Options',
    'Referrer-Policy',
    'Permissions-Policy',
    'X-XSS-Protection'
]

SENSITIVE_PATHS = [
    '/.env', '/.git/config', '/config.php', '/wp-config.php',
    '/admin', '/admin/', '/login', '/.htaccess',
    '/api/v1/', '/swagger.json', '/openapi.json',
    '/actuator', '/actuator/env', '/actuator/health',
    '/phpinfo.php', '/info.php', '/server-status',
    '/.well-known/security.txt', '/robots.txt',
    '/backup.zip', '/backup.sql', '/dump.sql',
    '/crossdomain.xml', '/sitemap.xml'
]

def scan_web_target(url: str) -> dict:
    """Scan a web application for misconfigs, missing headers, exposed paths."""
    import urllib.request
    import urllib.error

    if not url.startswith(('http://', 'https://')):
        url = 'http://' + url

    findings = []
    headers_found = {}
    missing_headers = []
    exposed_paths = []
    tls_issues = []
    info_disclosure = []

    # ── Header analysis ───────────────────────────────────────────────────────
    try:
        req = urllib.request.Request(url, headers={'User-Agent': 'VHunt-Scanner/1.5'})
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        resp = urllib.request.urlopen(req, context=ctx, timeout=10)
        headers_found = dict(resp.headers)

        # Check security headers
        for h in SECURITY_HEADERS:
            if h.lower() not in {k.lower() for k in headers_found}:
                missing_headers.append(h)
                findings.append({
                    'type':        'missing_header',
                    'title':       f'Missing Security Header: {h}',
                    'severity':    'MEDIUM' if h in ['Strict-Transport-Security', 'Content-Security-Policy'] else 'LOW',
                    'description': f'The {h} header is not set, reducing browser-level protection.',
                    'remediation': f'Add {h} to your web server configuration.'
                })

        # Info disclosure via server header
        server = headers_found.get('Server', headers_found.get('server', ''))
        if server:
            info_disclosure.append(f'Server header discloses: {server}')
            findings.append({
                'type':        'info_disclosure',
                'title':       f'Server Version Disclosure: {server}',
                'severity':    'LOW',
                'description': 'Server header reveals software version, aiding attacker fingerprinting.',
                'remediation': 'Remove or obscure the Server header in your web server config.'
            })

        # X-Powered-By
        powered = headers_found.get('X-Powered-By', headers_found.get('x-powered-by', ''))
        if powered:
            findings.append({
                'type':        'info_disclosure',
                'title':       f'Technology Disclosure: X-Powered-By: {powered}',
                'severity':    'LOW',
                'description': 'X-Powered-By header reveals backend technology stack.',
                'remediation': 'Remove X-Powered-By header from server configuration.'
            })

        # Check for HTTP (no TLS)
        if url.startswith('http://'):
            tls_issues.append('Site served over HTTP (no TLS encryption)')
            findings.append({
                'type':        'tls',
                'title':       'No TLS/HTTPS Encryption',
                'severity':    'HIGH',
                'description': 'Site is served over unencrypted HTTP, exposing all data in transit.',
                'remediation': 'Install an SSL/TLS certificate and redirect all HTTP to HTTPS.'
            })

    except Exception as e:
        findings.append({
            'type':     'error',
            'title':    f'Web scan error: {str(e)[:100]}',
            'severity': 'INFO'
        })

    # ── Sensitive path checks ─────────────────────────────────────────────────
    for path in SENSITIVE_PATHS[:15]:  # limit to avoid abuse
        try:
            test_url = url.rstrip('/') + path
            req = urllib.request.Request(test_url, headers={'User-Agent': 'VHunt-Scanner/1.5'})
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            resp = urllib.request.urlopen(req, context=ctx, timeout=5)
            if resp.status == 200:
                exposed_paths.append(path)
                severity = 'CRITICAL' if path in ['/.env', '/.git/config', '/wp-config.php'] else 'HIGH'
                findings.append({
                    'type':        'exposed_path',
                    'title':       f'Sensitive Path Exposed: {path}',
                    'severity':    severity,
                    'description': f'The path {path} returned HTTP 200 and may expose sensitive data.',
                    'remediation': f'Restrict access to {path} via server config or remove the file.'
                })
        except Exception:
            pass

    return {
        'url':             url,
        'headers':         headers_found,
        'missing_headers': missing_headers,
        'exposed_paths':   exposed_paths,
        'tls_issues':      tls_issues,
        'info_disclosure': info_disclosure,
        'findings':        findings
    }

# ─────────────────────────────────────────────────────────────────────────────
# TIER 1 — CVE CORRELATION ENGINE
# ─────────────────────────────────────────────────────────────────────────────

def correlate_cves(services: dict, version_hints: list = None) -> list:
    """Version-aware CVE correlation — requires version match when version is known."""
    db = get_db()
    matched_cves = []

    # Build structured service list: {service_name, version, banner}
    service_entries = []
    for port, svc in services.items():
        entry = {
            'port':    port,
            'service': (svc.get('service') or '').lower(),
            'version': (svc.get('version') or '').strip(),
            'banner':  (svc.get('banner')  or '').lower(),
        }
        service_entries.append(entry)

    if version_hints:
        for hint in version_hints:
            service_entries.append({'port': 0, 'service': hint.lower(), 'version': '', 'banner': ''})

    seen = set()

    for entry in service_entries:
        svc_name = entry['service']
        version  = entry['version']
        banner   = entry['banner']

        if not svc_name or svc_name in ('unknown', 'tcpwrapped'):
            # Try to get name from banner
            m = re.search(r'([a-zA-Z][a-zA-Z0-9_\-]{2,})[\/\s](\d[\d\.]+)', banner)
            if m:
                svc_name = m.group(1).lower()
                if not version:
                    version = m.group(2)

        if not svc_name:
            continue

        if version:
            # Active mode: match service + version substring in CVE description
            rows = db.execute("""
                SELECT cve_id, description, cvss_score, severity,
                       exploit_available, in_wild, published
                FROM vulnerabilities
                WHERE (LOWER(description) LIKE ? OR LOWER(description) LIKE ?)
                  AND (LOWER(description) LIKE ? OR LOWER(description) LIKE ?)
                ORDER BY cvss_score DESC
                LIMIT 8
            """, (
                f'%{svc_name}%', f'%{svc_name.replace("-"," ")}%',
                f'%{version}%',  f'%{version.split(".")[0]}.%',
            )).fetchall()
        else:
            # No version — use service name only, but limit to high severity
            rows = db.execute("""
                SELECT cve_id, description, cvss_score, severity,
                       exploit_available, in_wild, published
                FROM vulnerabilities
                WHERE LOWER(description) LIKE ?
                  AND cvss_score >= 7.0
                ORDER BY cvss_score DESC, exploit_available DESC
                LIMIT 5
            """, (f'%{svc_name}%',)).fetchall()

        for row in rows:
            cve = dict(row)
            if cve['cve_id'] in seen:
                continue
            seen.add(cve['cve_id'])
            cve['matched_service'] = svc_name
            cve['matched_version'] = version
            cve['matched_port']    = entry['port']
            # EPSS estimation
            if cve['exploit_available'] and cve['in_wild']:
                cve['epss_score'] = 0.85
                cve['epss_percentile'] = 95
            elif cve['exploit_available']:
                cve['epss_score'] = 0.45
                cve['epss_percentile'] = 72
            else:
                cve['epss_score'] = 0.08
                cve['epss_percentile'] = 30
            matched_cves.append(cve)

    db.close()
    return sorted(matched_cves, key=lambda x: (
        x.get('in_wild', 0),
        x.get('exploit_available', 0),
        x.get('cvss_score', 0)
    ), reverse=True)[:30]


def map_compliance(finding_type: str) -> dict:
    """Return compliance framework mappings for a finding type."""
    return COMPLIANCE_MAP.get(finding_type, {})

# ─────────────────────────────────────────────────────────────────────────────
# TIER 2 — RBVM (Risk-Based Vulnerability Management)
# ─────────────────────────────────────────────────────────────────────────────

def enrich_with_threat_intel(cve_id: str) -> dict:
    """Cross-reference a CVE with live V Hunt threat intel."""
    db = get_db()
    intel = {
        'actively_exploited': False,
        'threat_actors':      [],
        'malware_families':   [],
        'ioc_count':          0,
        'rbvm_priority':      'LOW',
        'rbvm_reason':        ''
    }

    # Check if CVE is in vuln table as actively exploited
    vuln = db.execute("""
        SELECT exploit_available, in_wild, cvss_score
        FROM vulnerabilities WHERE cve_id = ?
    """, (cve_id,)).fetchone()

    if vuln:
        intel['actively_exploited'] = bool(vuln['in_wild'])

    # Check if CVE appears in IOC descriptions or news
    ioc_count = db.execute("""
        SELECT COUNT(*) as cnt FROM iocs
        WHERE value LIKE ? OR source LIKE ?
    """, (f'%{cve_id}%', f'%{cve_id}%')).fetchone()
    intel['ioc_count'] = ioc_count['cnt'] if ioc_count else 0

    # Check news mentions
    news = db.execute("""
        SELECT title, summary FROM news_feed
        WHERE title LIKE ? OR summary LIKE ?
        LIMIT 3
    """, (f'%{cve_id}%', f'%{cve_id}%')).fetchall()

    # Check threat actors
    actors = db.execute("""
        SELECT name FROM threat_actors
        WHERE ttps LIKE ? LIMIT 3
    """, (f'%{cve_id}%',)).fetchall()
    intel['threat_actors'] = [a['name'] for a in actors]

    # RBVM Priority scoring
    if intel['actively_exploited'] and intel['ioc_count'] > 0:
        intel['rbvm_priority'] = 'CRITICAL'
        intel['rbvm_reason'] = f'Actively exploited in wild, {intel["ioc_count"]} IOCs in current feed'
    elif intel['actively_exploited']:
        intel['rbvm_priority'] = 'HIGH'
        intel['rbvm_reason'] = 'Confirmed in-wild exploitation'
    elif len(news) > 0:
        intel['rbvm_priority'] = 'MEDIUM'
        intel['rbvm_reason'] = f'Mentioned in {len(news)} recent threat intelligence articles'
    elif intel['threat_actors']:
        intel['rbvm_priority'] = 'MEDIUM'
        intel['rbvm_reason'] = f'Associated with threat actors: {", ".join(intel["threat_actors"][:2])}'
    else:
        intel['rbvm_priority'] = 'LOW'
        intel['rbvm_reason'] = 'No active threat intelligence correlation found'

    db.close()
    return intel

# ─────────────────────────────────────────────────────────────────────────────
# TIER 2 — SCA (Software Composition Analysis)
# ─────────────────────────────────────────────────────────────────────────────

def scan_dependencies(scan_path: str) -> list:
    """Scan requirements.txt / package.json for vulnerable dependencies."""
    db = get_db()
    results = []
    scan_path = Path(scan_path)

    dep_files = []
    if scan_path.is_file():
        dep_files = [scan_path]
    else:
        dep_files = list(scan_path.rglob('requirements*.txt')) + \
                    list(scan_path.rglob('package.json')) + \
                    list(scan_path.rglob('Pipfile')) + \
                    list(scan_path.rglob('pyproject.toml'))

    for dep_file in dep_files[:10]:
        try:
            content = dep_file.read_text(errors='ignore')
            packages = _parse_packages(str(dep_file), content)

            for pkg, version in packages:
                # Query CVE DB for this package
                rows = db.execute("""
                    SELECT cve_id, description, cvss_score, severity
                    FROM vulnerabilities
                    WHERE LOWER(description) LIKE ?
                    ORDER BY cvss_score DESC LIMIT 3
                """, (f'%{pkg.lower()}%',)).fetchall()

                for row in rows:
                    results.append({
                        'file':          str(dep_file),
                        'package':       pkg,
                        'version':       version,
                        'cve_id':        row['cve_id'],
                        'severity':      row['severity'],
                        'cvss_score':    row['cvss_score'],
                        'description':   row['description'][:200],
                        'fixed_version': 'Check vendor advisory'
                    })
        except Exception:
            continue

    db.close()
    return results

def _parse_packages(filepath: str, content: str) -> list:
    """Parse package names and versions from dependency files."""
    packages = []
    if 'requirements' in filepath or filepath.endswith('.txt'):
        for line in content.splitlines():
            line = line.strip()
            if line and not line.startswith('#'):
                # Handle: package==1.0, package>=1.0, package
                m = re.match(r'^([A-Za-z0-9_\-\.]+)([>=<!~^]{0,2})([\d\.]*)', line)
                if m:
                    packages.append((m.group(1), m.group(3) or 'unknown'))
    elif 'package.json' in filepath:
        try:
            data = json.loads(content)
            for section in ['dependencies', 'devDependencies']:
                for pkg, ver in data.get(section, {}).items():
                    packages.append((pkg, ver.lstrip('^~>=<')))
        except Exception:
            pass
    return packages

# ─────────────────────────────────────────────────────────────────────────────
# TIER 2 — SECRET / CREDENTIAL SCANNING
# ─────────────────────────────────────────────────────────────────────────────

SECRET_PATTERNS = [
    ('AWS Access Key',      r'AKIA[0-9A-Z]{16}',                                       'CRITICAL'),
    ('AWS Secret Key',      r'(?i)aws.{0,20}secret.{0,20}["\']([A-Za-z0-9/+=]{40})',   'CRITICAL'),
    ('Private Key',         r'-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----',    'CRITICAL'),
    ('Generic API Key',     r'(?i)(api[_\-]?key|apikey)\s*[=:]\s*["\']?([A-Za-z0-9_\-]{20,})', 'HIGH'),
    ('Generic Secret',      r'(?i)(secret|password|passwd|pwd)\s*[=:]\s*["\']([^"\'\s]{8,})',   'HIGH'),
    ('Bearer Token',        r'(?i)bearer\s+[A-Za-z0-9\-_\.]{20,}',                     'HIGH'),
    ('GitHub Token',        r'ghp_[A-Za-z0-9]{36}',                                    'CRITICAL'),
    ('Slack Token',         r'xox[baprs]-[A-Za-z0-9\-]{10,}',                          'HIGH'),
    ('Google API Key',      r'AIza[0-9A-Za-z_\-]{35}',                                 'HIGH'),
    ('Stripe Key',          r'(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{24,}',              'CRITICAL'),
    ('Database URL',        r'(?i)(mysql|postgresql|mongodb|redis)://[^\s"\']+',        'HIGH'),
    ('JWT Token',           r'eyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+', 'MEDIUM'),
]

EXCLUDE_EXTENSIONS = {'.jpg', '.jpeg', '.png', '.gif', '.ico', '.svg',
                      '.pdf', '.zip', '.tar', '.gz', '.pyc', '.pyo'}

def scan_secrets(scan_path: str) -> list:
    """Scan files for hardcoded secrets and credentials."""
    results = []
    scan_path = Path(scan_path)

    files = []
    if scan_path.is_file():
        files = [scan_path]
    else:
        for f in scan_path.rglob('*'):
            if f.is_file() and f.suffix.lower() not in EXCLUDE_EXTENSIONS:
                # Skip large files and binary files
                try:
                    if f.stat().st_size < 500_000:
                        files.append(f)
                except Exception:
                    pass

    for filepath in files[:200]:  # cap file count
        try:
            content = filepath.read_text(errors='ignore')
            for line_no, line in enumerate(content.splitlines(), 1):
                for secret_type, pattern, severity in SECRET_PATTERNS:
                    if re.search(pattern, line):
                        # Mask the actual value
                        masked = re.sub(r'[A-Za-z0-9/+=]{6,}', lambda m: m.group(0)[:4] + '****', line.strip())
                        results.append({
                            'file':        str(filepath),
                            'line_number': line_no,
                            'secret_type': secret_type,
                            'severity':    severity,
                            'masked':      masked[:200]
                        })
                        break  # one match per line
        except Exception:
            continue

    return results

# ─────────────────────────────────────────────────────────────────────────────
# TIER 3 — ATTACK PATH MAPPING
# ─────────────────────────────────────────────────────────────────────────────

def build_attack_paths(scan_result: dict, findings: list) -> list:
    """Build graph-based attack paths from scan findings."""
    paths = []

    open_ports = scan_result.get('open_ports', [])
    high_risk  = scan_result.get('high_risk', [])
    ip         = scan_result.get('ip', 'target')

    # Path 1: Internet → exposed service → lateral movement
    for hr in high_risk:
        port   = hr['port']
        reason = hr['reason']
        service = SERVICE_BANNERS.get(port, str(port))

        nodes = [
            {'id': 'internet',    'label': 'Internet',          'type': 'source'},
            {'id': f'port_{port}','label': f'{service}:{port}', 'type': 'service', 'risk': 'HIGH'},
            {'id': ip,            'label': f'Host ({ip})',       'type': 'asset'},
        ]

        # Add database if DB port is open
        db_ports = {3306: 'MySQL', 5432: 'PostgreSQL', 27017: 'MongoDB', 6379: 'Redis'}
        for db_port, db_name in db_ports.items():
            if db_port in open_ports and db_port != port:
                nodes.append({'id': f'db_{db_port}', 'label': f'{db_name} DB', 'type': 'crown_jewel'})

        edges = []
        for i in range(len(nodes) - 1):
            edges.append({
                'from':  nodes[i]['id'],
                'to':    nodes[i+1]['id'],
                'label': 'exploits' if i == 0 else 'pivots to'
            })

        risk_score = 9.0 if port in [445, 3389, 2375] else 7.5

        paths.append({
            'title':       f'Attack Path via {service}:{port}',
            'description': f'{reason} → Host compromise → potential lateral movement',
            'nodes':       nodes,
            'edges':       edges,
            'risk_score':  risk_score,
            'mitre_chain': _get_mitre_chain(port)
        })

    # Path 2: Web app path if web ports open
    web_findings = [f for f in findings if f.get('type') in ['exposed_path', 'tls', 'missing_header']]
    if web_findings and (80 in open_ports or 443 in open_ports or 8080 in open_ports):
        critical_web = [f for f in web_findings if f.get('severity') in ['CRITICAL', 'HIGH']]
        if critical_web:
            paths.append({
                'title':       'Web Application Attack Path',
                'description': f'{len(critical_web)} high-severity web findings create exploitation chain',
                'nodes': [
                    {'id': 'attacker',  'label': 'Attacker',        'type': 'source'},
                    {'id': 'webapp',    'label': 'Web Application',  'type': 'service', 'risk': 'HIGH'},
                    {'id': 'webserver', 'label': 'Web Server',       'type': 'asset'},
                    {'id': 'internal',  'label': 'Internal Network', 'type': 'crown_jewel'}
                ],
                'edges': [
                    {'from': 'attacker',  'to': 'webapp',    'label': 'exploits misconfig'},
                    {'from': 'webapp',    'to': 'webserver', 'label': 'RCE / file read'},
                    {'from': 'webserver', 'to': 'internal',  'label': 'pivot'}
                ],
                'risk_score':  8.0,
                'mitre_chain': ['T1190 (Exploit Public-Facing App)', 'T1059 (Command Execution)', 'T1021 (Remote Services)']
            })

    return paths

def _get_mitre_chain(port: int) -> list:
    chains = {
        445:   ['T1566 (Phishing)', 'T1021.002 (SMB)', 'T1486 (Ransomware)'],
        3389:  ['T1110 (Brute Force)', 'T1021.001 (RDP)', 'T1078 (Valid Accounts)'],
        22:    ['T1110 (Brute Force)', 'T1021.004 (SSH)', 'T1059.004 (Unix Shell)'],
        6379:  ['T1190 (Exploit Public App)', 'T1505 (Server Software)', 'T1078 (Valid Accounts)'],
        27017: ['T1190 (Exploit Public App)', 'T1213 (Data from Info Repos)'],
        2375:  ['T1190 (Exploit Public App)', 'T1611 (Escape to Host)', 'T1078 (Valid Accounts)'],
        9200:  ['T1190 (Exploit Public App)', 'T1213 (Data from Info Repos)'],
    }
    return chains.get(port, ['T1190 (Initial Access)', 'T1059 (Execution)'])

# ─────────────────────────────────────────────────────────────────────────────
# TIER 4 — AI REMEDIATION ENGINE
# ─────────────────────────────────────────────────────────────────────────────

def generate_ai_fix(finding: dict, ai_provider=None) -> dict:
    """Use AI swarm to generate remediation + validate with second provider."""
    try:
        from modules.ai_provider import query_ai

        prompt = f"""You are a senior security engineer. Generate a specific, actionable remediation for this vulnerability finding.

Finding Title: {finding.get('title', 'Unknown')}
Type: {finding.get('type', 'unknown')}
Severity: {finding.get('severity', 'MEDIUM')}
Description: {finding.get('description', '')}
Target: {finding.get('host', 'web application')}

Provide:
1. Immediate fix (bash/config command if applicable)
2. Ansible playbook snippet (if applicable)
3. Verification command to confirm fix
4. Estimated fix time

Respond in JSON:
{{
  "immediate_fix": "...",
  "ansible_snippet": "...",
  "verify_command": "...",
  "fix_time": "...",
  "risk_if_unfixed": "..."
}}"""

        # Provider 1: Generate fix (Groq)
        fix_response = query_ai(prompt, provider='groq')

        # Provider 2: Validate fix (Gemini)
        validate_prompt = f"""As a security reviewer, validate this remediation advice for correctness and safety.
Original finding: {finding.get('title')}
Proposed fix: {fix_response[:500]}

Reply with: {{"valid": true/false, "concerns": "...", "approved_fix": "..."}}"""

        validation = query_ai(validate_prompt, provider='gemini')

        return {
            'primary_fix':  fix_response,
            'validation':   validation,
            'dual_verified': True,
            'generated_at': datetime.now().isoformat()
        }

    except Exception as e:
        return {
            'primary_fix':  finding.get('remediation', 'See vendor advisory'),
            'validation':   'AI validation unavailable',
            'dual_verified': False,
            'error':        str(e)
        }

# ─────────────────────────────────────────────────────────────────────────────
# MAIN SCAN ORCHESTRATOR
# ─────────────────────────────────────────────────────────────────────────────

def run_scan(target: str, scan_type: str = 'full', sca_path: str = None,
             secret_path: str = None, ai_remediation: bool = False) -> dict:
    """
    Main scan entry point.
    scan_type: 'network' | 'web' | 'full' | 'sca' | 'secret'
    """
    init_va_schema()
    db = get_db()

    started = datetime.now().isoformat()
    cursor = db.execute("""
        INSERT INTO va_scans (target, scan_type, status, started_at)
        VALUES (?, ?, 'running', ?)
    """, (target, scan_type, started))
    scan_id = cursor.lastrowid
    db.commit()

    all_findings = []
    network_result = {}
    web_result = {}
    sca_results = []
    secret_results = []
    attack_paths = []

    try:
        # ── Network scan ──────────────────────────────────────────────────────
        if scan_type in ('network', 'full'):
            network_result = scan_network_target(target)

            if 'error' not in network_result:
                # Save asset
                db.execute("""
                    INSERT INTO va_assets (ip, hostname, os, open_ports, services, scan_id)
                    VALUES (?, ?, ?, ?, ?, ?)
                """, (
                    network_result['ip'],
                    network_result['hostname'],
                    network_result['os'],
                    json.dumps(network_result['open_ports']),
                    json.dumps(network_result['services']),
                    scan_id
                ))

                # High-risk port findings
                for hr in network_result['high_risk']:
                    finding = {
                        'type':        'open_port',
                        'title':       f"High-Risk Port Open: {hr['port']} ({SERVICE_BANNERS.get(hr['port'], 'unknown')})",
                        'severity':    'HIGH',
                        'host':        network_result['ip'],
                        'port':        hr['port'],
                        'service':     SERVICE_BANNERS.get(hr['port'], 'unknown'),
                        'description': hr['reason'],
                        'remediation': f"Close port {hr['port']} if not required, or restrict via firewall.",
                        'compliance':  map_compliance('open_port')
                    }
                    all_findings.append(finding)

                # CVE correlation
                cves = correlate_cves(network_result['services'])
                for cve in cves:
                    rbvm = enrich_with_threat_intel(cve['cve_id'])
                    finding = {
                        'type':        'cve',
                        'title':       f"{cve['cve_id']} — {cve.get('description', '')[:80]}",
                        'severity':    cve.get('severity', 'MEDIUM'),
                        'host':        network_result['ip'],
                        'cve_id':      cve['cve_id'],
                        'cvss4_score': cve.get('cvss_score', 0),
                        'epss_score':  cve.get('epss_score', 0),
                        'description': cve.get('description', ''),
                        'remediation': 'Apply vendor patch. See NVD for details.',
                        'rbvm':        rbvm,
                        'exploit_available': cve.get('exploit_available', 0),
                        'in_wild':     cve.get('in_wild', 0),
                        'compliance':  {}
                    }
                    all_findings.append(finding)

                # Attack path mapping
                attack_paths = build_attack_paths(network_result, all_findings)

        # ── Web scan ──────────────────────────────────────────────────────────
        if scan_type in ('web', 'full'):
            # Determine URL
            web_target = target
            if not target.startswith('http'):
                if 443 in network_result.get('open_ports', []):
                    web_target = f'https://{target}'
                elif 80 in network_result.get('open_ports', []) or scan_type == 'web':
                    web_target = f'http://{target}'

            if web_target.startswith('http'):
                web_result = scan_web_target(web_target)
                for wf in web_result['findings']:
                    wf['host'] = target
                    wf['compliance'] = map_compliance(wf.get('type', ''))
                    all_findings.append(wf)

        # ── SCA scan ──────────────────────────────────────────────────────────
        if scan_type in ('sca', 'full') and sca_path:
            sca_results = scan_dependencies(sca_path)
            for sca in sca_results:
                db.execute("""
                    INSERT INTO va_sca_results
                    (scan_id, file_path, package_name, version, cve_id, severity, fixed_version)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                """, (scan_id, sca['file'], sca['package'], sca['version'],
                      sca['cve_id'], sca['severity'], sca.get('fixed_version', '')))

        # ── Secret scan ───────────────────────────────────────────────────────
        if scan_type in ('secret', 'full') and secret_path:
            secret_results = scan_secrets(secret_path)
            for sec in secret_results:
                db.execute("""
                    INSERT INTO va_secrets
                    (scan_id, file_path, line_number, secret_type, masked_value, severity)
                    VALUES (?, ?, ?, ?, ?, ?)
                """, (scan_id, sec['file'], sec['line_number'],
                      sec['secret_type'], sec['masked'], sec['severity']))

        # ── Persist findings ──────────────────────────────────────────────────
        critical = high = 0
        for f in all_findings:
            sev = f.get('severity', 'INFO')
            if sev == 'CRITICAL': critical += 1
            elif sev == 'HIGH':   high += 1

            # AI fix for critical/high if requested
            if ai_remediation and sev in ('CRITICAL', 'HIGH'):
                ai_fix = generate_ai_fix(f)
                f['ai_fix'] = json.dumps(ai_fix)
            else:
                f['ai_fix'] = ''

            cursor2 = db.execute("""
                INSERT INTO va_findings
                (scan_id, host, port, service, cve_id, severity, cvss4_score,
                 epss_score, title, description, remediation, ai_fix,
                 exploit_available, in_wild, compliance_frameworks, evidence)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                scan_id,
                f.get('host', target),
                f.get('port'),
                f.get('service', ''),
                f.get('cve_id', ''),
                sev,
                f.get('cvss4_score', 0),
                f.get('epss_score', 0),
                f.get('title', ''),
                f.get('description', '')[:500],
                f.get('remediation', ''),
                f.get('ai_fix', ''),
                f.get('exploit_available', 0),
                f.get('in_wild', 0),
                json.dumps(f.get('compliance', {})),
                json.dumps(f.get('rbvm', {}))
            ))
            finding_id = cursor2.lastrowid

            # Compliance records
            for framework, (control_id, control_name) in f.get('compliance', {}).items():
                db.execute("""
                    INSERT INTO va_compliance
                    (finding_id, framework, control_id, control_name, status)
                    VALUES (?, ?, ?, ?, 'FAIL')
                """, (finding_id, framework, control_id, control_name))

        # Save attack paths
        for path in attack_paths:
            db.execute("""
                INSERT INTO va_attack_paths (scan_id, path_json, risk_score, description)
                VALUES (?, ?, ?, ?)
            """, (scan_id, json.dumps(path), path['risk_score'], path['description']))

        # Update scan record
        db.execute("""
            UPDATE va_scans SET
                status = 'completed',
                findings_count = ?,
                critical_count = ?,
                high_count = ?,
                finished_at = ?
            WHERE scan_id = ?
        """, (len(all_findings), critical, high, datetime.now().isoformat(), scan_id))
        db.commit()

    except Exception as e:
        db.execute("""
            UPDATE va_scans SET status='failed', error=?, finished_at=?
            WHERE scan_id=?
        """, (str(e)[:500], datetime.now().isoformat(), scan_id))
        db.commit()
        db.close()
        return {'error': str(e), 'scan_id': scan_id}

    db.close()

    return {
        'scan_id':        scan_id,
        'target':         target,
        'scan_type':      scan_type,
        'status':         'completed',
        'findings':       all_findings,
        'network':        network_result,
        'web':            web_result,
        'sca':            sca_results,
        'secrets':        secret_results,
        'attack_paths':   attack_paths,
        'summary': {
            'total':    len(all_findings),
            'critical': critical,
            'high':     high,
            'medium':   sum(1 for f in all_findings if f.get('severity') == 'MEDIUM'),
            'low':      sum(1 for f in all_findings if f.get('severity') == 'LOW'),
        }
    }

# ─────────────────────────────────────────────────────────────────────────────
# STATS & HISTORY
# ─────────────────────────────────────────────────────────────────────────────

def get_va_stats() -> dict:
    db = get_db()
    scans    = db.execute("SELECT COUNT(*) as c FROM va_scans").fetchone()
    findings = db.execute("SELECT COUNT(*) as c FROM va_findings").fetchone()
    critical = db.execute("SELECT COUNT(*) as c FROM va_findings WHERE severity='CRITICAL'").fetchone()
    high     = db.execute("SELECT COUNT(*) as c FROM va_findings WHERE severity='HIGH'").fetchone()
    assets   = db.execute("SELECT COUNT(*) as c FROM va_assets").fetchone()
    secrets  = db.execute("SELECT COUNT(*) as c FROM va_secrets").fetchone()
    sca      = db.execute("SELECT COUNT(*) as c FROM va_sca_results").fetchone()
    recent   = db.execute("""
        SELECT scan_id, target, scan_type, status, findings_count,
               critical_count, high_count, started_at
        FROM va_scans ORDER BY scan_id DESC LIMIT 10
    """).fetchall()
    db.close()
    return {
        'total_scans':    scans['c'],
        'total_findings': findings['c'],
        'critical':       critical['c'],
        'high':           high['c'],
        'assets':         assets['c'],
        'secrets_found':  secrets['c'],
        'sca_vulns':      sca['c'],
        'recent_scans':   [dict(r) for r in recent]
    }

def get_scan_detail(scan_id: int) -> dict:
    db = get_db()
    scan     = db.execute("SELECT * FROM va_scans WHERE scan_id=?", (scan_id,)).fetchone()
    findings = db.execute("SELECT * FROM va_findings WHERE scan_id=? ORDER BY cvss4_score DESC", (scan_id,)).fetchall()
    assets   = db.execute("SELECT * FROM va_assets WHERE scan_id=?", (scan_id,)).fetchall()
    paths    = db.execute("SELECT * FROM va_attack_paths WHERE scan_id=?", (scan_id,)).fetchall()
    sca      = db.execute("SELECT * FROM va_sca_results WHERE scan_id=?", (scan_id,)).fetchall()
    secrets  = db.execute("SELECT * FROM va_secrets WHERE scan_id=?", (scan_id,)).fetchall()
    db.close()

    if not scan:
        return {'error': 'Scan not found'}

    return {
        'scan':     dict(scan),
        'findings': [dict(f) for f in findings],
        'assets':   [dict(a) for a in assets],
        'paths':    [dict(p) for p in paths],
        'sca':      [dict(s) for s in sca],
        'secrets':  [dict(s) for s in secrets]
    }
