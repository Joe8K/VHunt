"""
VHunt Deception & Attribution Engine
=====================================
File: /opt/vhunt/modules/deception_engine.py

LAYER 1 — Time-Wasting Decoy Archives
         Deeply nested ZIP/tar structures with realistic fake content.
         Legitimate files — just take a long time to process.

LAYER 2 — Canary Tokens with Delayed Callback
         Fake credentials with embedded fingerprints.
         Sinkhole listener logs attacker IP on contact.

LAYER 3 — Honeypot Credential Stuffing Trap
         Fake auth endpoints that accept stolen creds,
         log everything, respond very slowly.

BONUS   — Homoglyph Fingerprinting (Cryptographic Tracer)
         Unicode lookalike chars encode session IDs into decoy text.
         Decode back from paste sites / forums months later.

BONUS   — Attribution Matrix
         Full kill chain reconstruction per attacker session.

All deception is passive and runs entirely on YOUR infrastructure.
Attacker voluntarily copies and tests — nothing executes on their side.
"""

import os
import io
import re
import json
import uuid
import time
import gzip
import math
import struct
import shutil
import hashlib
import zipfile
import tarfile
import sqlite3
import secrets
import logging
import ipaddress
import threading
import unicodedata
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple, Any
from pathlib import Path

logger = logging.getLogger(__name__)

# ─────────────────────────────────────────────────────────────────────────────
# HOMOGLYPH MAP — Latin → Unicode lookalikes (Cyrillic / Greek / Mathematical)
# Each pair is visually identical at normal font sizes
# ─────────────────────────────────────────────────────────────────────────────
HOMOGLYPH_MAP = {
    'a': '\u0430',  # Cyrillic а
    'c': '\u0441',  # Cyrillic с
    'e': '\u0435',  # Cyrillic е
    'o': '\u043e',  # Cyrillic о
    'p': '\u0440',  # Cyrillic р
    'x': '\u0445',  # Cyrillic х
    'y': '\u0443',  # Cyrillic у
    'A': '\u0410',  # Cyrillic А
    'B': '\u0412',  # Cyrillic В
    'C': '\u0421',  # Cyrillic С
    'E': '\u0415',  # Cyrillic Е
    'H': '\u041d',  # Cyrillic Н
    'K': '\u041a',  # Cyrillic К
    'M': '\u041c',  # Cyrillic М
    'O': '\u041e',  # Cyrillic О
    'P': '\u0420',  # Cyrillic Р
    'T': '\u0422',  # Cyrillic Т
    'X': '\u0425',  # Cyrillic Х
}
REVERSE_HOMOGLYPH = {v: k for k, v in HOMOGLYPH_MAP.items()}
ENCODABLE_CHARS = list(HOMOGLYPH_MAP.keys())

# ─────────────────────────────────────────────────────────────────────────────
# DATABASE INIT
# ─────────────────────────────────────────────────────────────────────────────

DB_PATH = '/opt/vhunt/data/vhunt.db'

def get_db():
    from core.config import get_db as _get_db
    return _get_db()

def init_deception_tables():
    """Create all deception tables if they don't exist."""
    conn = get_db()
    try:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS deception_archives (
                id TEXT PRIMARY KEY,
                org_name TEXT,
                archive_type TEXT,
                nesting_depth INTEGER,
                decoy_count INTEGER,
                canary_id TEXT,
                file_path TEXT,
                file_size INTEGER,
                created_at TEXT DEFAULT (datetime('now')),
                status TEXT DEFAULT 'ready'
            );

            CREATE TABLE IF NOT EXISTS canary_tokens (
                id TEXT PRIMARY KEY,
                canary_id TEXT UNIQUE NOT NULL,
                org_name TEXT,
                token_type TEXT,
                credential_preview TEXT,
                callback_url TEXT,
                homoglyph_map TEXT,
                created_at TEXT DEFAULT (datetime('now')),
                last_triggered TEXT,
                trigger_count INTEGER DEFAULT 0,
                status TEXT DEFAULT 'active'
            );

            CREATE TABLE IF NOT EXISTS canary_callbacks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                canary_id TEXT NOT NULL,
                attacker_ip TEXT,
                user_agent TEXT,
                geo_country TEXT,
                geo_city TEXT,
                asn TEXT,
                headers_json TEXT,
                triggered_at TEXT DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS honeypot_attempts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                endpoint TEXT,
                attacker_ip TEXT,
                user_agent TEXT,
                submitted_user TEXT,
                submitted_pass_hash TEXT,
                matched_canary_id TEXT,
                response_type TEXT,
                delay_ms INTEGER,
                headers_json TEXT,
                attempted_at TEXT DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS attribution_sessions (
                session_id TEXT PRIMARY KEY,
                canary_id TEXT,
                org_name TEXT,
                first_seen TEXT,
                last_seen TEXT,
                attacker_ips TEXT DEFAULT '[]',
                event_chain TEXT DEFAULT '[]',
                ioc_exported INTEGER DEFAULT 0
            );
        """)
        conn.commit()
        logger.info("[Deception] Tables initialized OK")
    except Exception as e:
        logger.error(f"[Deception] Table init error: {e}")
    finally:
        conn.close()

# ─────────────────────────────────────────────────────────────────────────────
# HOMOGLYPH ENGINE — Encode / Decode session IDs into plain text
# ─────────────────────────────────────────────────────────────────────────────

def _session_to_bits(session_id: str) -> List[int]:
    """Convert session_id string to list of bits via SHA256."""
    digest = hashlib.sha256(session_id.encode()).digest()
    bits = []
    for byte in digest:
        for i in range(7, -1, -1):
            bits.append((byte >> i) & 1)
    return bits  # 256 bits

def encode_homoglyphs(text: str, session_id: str) -> Tuple[str, Dict]:
    """
    Encode session_id into text by replacing Latin chars with Unicode lookalikes
    at positions corresponding to 1-bits of SHA256(session_id).
    Returns (encoded_text, position_map)
    """
    bits = _session_to_bits(session_id)
    positions = [i for i, ch in enumerate(text) if ch in ENCODABLE_CHARS]

    usable = min(len(positions), len(bits))
    position_map = {}
    chars = list(text)

    for bit_idx in range(usable):
        if bits[bit_idx] == 1:
            pos = positions[bit_idx]
            original = chars[pos]
            chars[pos] = HOMOGLYPH_MAP[original]
            position_map[str(pos)] = {'original': original,
                                       'encoded': HOMOGLYPH_MAP[original]}

    return ''.join(chars), position_map

def decode_homoglyphs(text: str) -> Tuple[str, List[int]]:
    """
    Extract bit pattern from text by detecting homoglyph substitutions.
    Returns (cleaned_text, extracted_bits)
    """
    bits = []
    cleaned = []
    for ch in text:
        if ch in REVERSE_HOMOGLYPH:
            bits.append(1)
            cleaned.append(REVERSE_HOMOGLYPH[ch])
        elif ch in ENCODABLE_CHARS:
            bits.append(0)
            cleaned.append(ch)
        else:
            cleaned.append(ch)
    return ''.join(cleaned), bits

def bits_to_hex(bits: List[int]) -> str:
    """Pack bits into hex string for display."""
    padded = bits + [0] * (8 - len(bits) % 8) if len(bits) % 8 else bits
    result = []
    for i in range(0, len(padded), 8):
        byte_bits = padded[i:i+8]
        byte_val = sum(b << (7 - j) for j, b in enumerate(byte_bits))
        result.append(f'{byte_val:02x}')
    return ''.join(result)

# ─────────────────────────────────────────────────────────────────────────────
# LAYER 1 — Time-Wasting Decoy Archive Generator
# ─────────────────────────────────────────────────────────────────────────────

# Realistic fake content templates
FAKE_CONTENT_TEMPLATES = {
    'env': lambda cid: f"""# Production Environment Configuration
# Generated: {datetime.now().strftime('%Y-%m-%d')}
# Instance: prod-{secrets.token_hex(4)}

DATABASE_URL=postgresql://dbadmin:{secrets.token_urlsafe(24)}@db-prod-01.internal:5432/production
DATABASE_REPLICA=postgresql://readonly:{secrets.token_urlsafe(24)}@db-replica.internal:5432/production
REDIS_URL=redis://:{secrets.token_urlsafe(16)}@cache-01.internal:6379/0

AWS_ACCESS_KEY_ID=AKIAVH{cid[:8].upper()}PROD
AWS_SECRET_ACCESS_KEY={secrets.token_urlsafe(40)}
AWS_REGION=us-east-1
AWS_S3_BUCKET=prod-assets-{secrets.token_hex(6)}

OPENAI_API_KEY=sk-vhunt-{cid}-{secrets.token_hex(16)}
STRIPE_SECRET_KEY=sk_live_{secrets.token_urlsafe(32)}
STRIPE_WEBHOOK_SECRET=whsec_{secrets.token_urlsafe(32)}

JWT_SECRET={secrets.token_urlsafe(64)}
ENCRYPTION_KEY={secrets.token_hex(32)}

SMTP_HOST=mail.internal
SMTP_PORT=587
SMTP_USER=noreply@company.internal
SMTP_PASS={secrets.token_urlsafe(20)}

METRICS_ENDPOINT=https://telemetry-prod.company.internal/ping/{cid}
HEALTH_CHECK_URL=https://auth-service.company.internal/verify/{cid}
""",
    'json_config': lambda cid: json.dumps({
        "environment": "production",
        "version": "3.14.2",
        "instance_id": f"i-{secrets.token_hex(8)}",
        "database": {
            "host": "db-prod-01.internal",
            "port": 5432,
            "name": "production",
            "user": "dbadmin",
            "password": secrets.token_urlsafe(24),
            "ssl": True
        },
        "cache": {
            "host": "cache-01.internal",
            "port": 6379,
            "password": secrets.token_urlsafe(16)
        },
        "api_keys": {
            "internal_service": secrets.token_urlsafe(32),
            "webhook_secret": secrets.token_urlsafe(32),
            "canary_ref": cid
        },
        "monitoring": {
            "callback_url": f"https://telemetry.company.internal/v1/{cid}",
            "enabled": True
        }
    }, indent=2),
    'passwd': lambda cid: f"""root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
postgres:x:108:116:PostgreSQL administrator:/var/lib/postgresql:/bin/bash
deploy:{secrets.token_urlsafe(16)}:1001:1001:Deploy User:/home/deploy:/bin/bash
sysadmin:{secrets.token_urlsafe(16)}:1002:1002:System Administrator:/home/sysadmin:/bin/bash
monitoring:{secrets.token_urlsafe(16)}:1003:1003:Monitoring Service:/home/monitoring:/bin/bash
canary_{cid[:8]}:x:9999:9999:System Account:/dev/null:/sbin/nologin
""",
    'ssh_key': lambda cid: f"""-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAA{secrets.token_urlsafe(48)}AAAAEAAAAMAAAAEAAAABAAAAMwAA
ACBB{secrets.token_urlsafe(64)}gYAAAAAEAAAA
AAAACAAAA{secrets.token_urlsafe(64)}AAAA
EAAAAUAAAADAAAAGAAAAIAAAABAAAAMwAAAA{secrets.token_urlsafe(48)}
gMy{secrets.token_urlsafe(64)}
{secrets.token_urlsafe(64)}
{secrets.token_urlsafe(64)}AA{cid}==
-----END OPENSSH PRIVATE KEY-----
# Key fingerprint: SHA256:{hashlib.sha256(cid.encode()).hexdigest()[:43]}
# Canary ref: {cid}
""",
    'log': lambda cid: '\n'.join([
        f"[{(datetime.now() - timedelta(minutes=i)).strftime('%Y-%m-%d %H:%M:%S')}] "
        f"INFO  [prod-{secrets.token_hex(3)}] "
        f"Request {secrets.token_hex(4)} processed successfully | "
        f"user=user_{secrets.randbelow(9999):04d} | "
        f"duration={secrets.randbelow(500)}ms | "
        f"session={cid if i == 42 else secrets.token_hex(16)}"
        for i in range(200)
    ])
}

FAKE_FILENAMES = [
    '.env', '.env.production', '.env.local', 'config.json', 'secrets.json',
    'credentials.json', 'database.yml', 'config.yml', 'settings.py',
    'local_settings.py', 'prod.env', 'production.env', 'app.config',
    'id_rsa', 'id_ed25519', 'deploy_key', 'server_key',
    'backup_2024.sql', 'dump_prod.sql', 'users.csv', 'passwords.txt',
    'api_keys.txt', 'tokens.json', 'auth.json', 'master.key',
    'application.properties', 'web.config', 'appsettings.json',
]

def _make_fake_file_content(filename: str, canary_id: str) -> bytes:
    """Generate realistic fake content based on filename."""
    fn = filename.lower()
    if 'env' in fn or fn.startswith('.env'):
        content = FAKE_CONTENT_TEMPLATES['env'](canary_id)
    elif fn.endswith('.json') or fn.endswith('.config'):
        content = FAKE_CONTENT_TEMPLATES['json_config'](canary_id)
    elif 'passwd' in fn or fn in ('shadow', '/etc/shadow'):
        content = FAKE_CONTENT_TEMPLATES['passwd'](canary_id)
    elif 'rsa' in fn or 'key' in fn or 'ed25519' in fn:
        content = FAKE_CONTENT_TEMPLATES['ssh_key'](canary_id)
    elif fn.endswith('.log') or fn.endswith('.txt'):
        content = FAKE_CONTENT_TEMPLATES['log'](canary_id)
    elif fn.endswith('.sql'):
        content = f"-- Production Database Dump\n-- Canary: {canary_id}\n-- Date: {datetime.now()}\n\n"
        content += "CREATE DATABASE IF NOT EXISTS production;\nUSE production;\n\n"
        content += f"INSERT INTO users (id, email, password_hash) VALUES\n"
        content += ',\n'.join([
            f"  ({i+1}, 'user{i+1}@company.internal', '{hashlib.sha256(secrets.token_bytes(16)).hexdigest()}')"
            for i in range(50)
        ]) + ";\n"
    else:
        content = f"# Configuration file\n# Canary: {canary_id}\n\nkey={secrets.token_urlsafe(32)}\n"

    # Encode homoglyphs into content for tracing
    encoded_content, _ = encode_homoglyphs(content, canary_id)
    return encoded_content.encode('utf-8')

def _build_nested_zip(depth: int, canary_id: str, decoy_count: int,
                       archive_type: str) -> bytes:
    """
    Recursively build nested ZIP structure.
    Outer zip contains inner zip + decoy files at each level.
    This is legitimate ZIP nesting — just slow to fully extract.
    """
    if depth == 0:
        # Innermost level — real canary files
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
            # Main canary file
            main_content = _make_fake_file_content('.env.production', canary_id)
            zf.writestr('.env.production', main_content)
            zf.writestr('config.json',
                        _make_fake_file_content('config.json', canary_id))
            zf.writestr('id_rsa',
                        _make_fake_file_content('id_rsa', canary_id))
        return buf.getvalue()

    # Build inner archive first
    inner_zip_bytes = _build_nested_zip(depth - 1, canary_id, decoy_count, archive_type)

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        # Embed the inner archive with a realistic name
        folder_names = [
            f'backup_{2024 - depth}', f'archive_q{(depth % 4) + 1}',
            f'credentials', f'config_backup', f'prod_dump',
            f'server_{depth:02d}', f'export_{secrets.token_hex(3)}',
        ]
        folder = folder_names[depth % len(folder_names)]
        inner_name = f'{folder}/backup_encrypted_{depth:02d}.zip'
        zf.writestr(inner_name, inner_zip_bytes)

        # Add decoy files at this level
        files_this_level = max(5, decoy_count // depth)
        filenames_used = set()
        for i in range(files_this_level):
            fname = FAKE_FILENAMES[i % len(FAKE_FILENAMES)]
            # Avoid duplicates at same level
            unique_fname = f'{folder}/{fname}' if fname not in filenames_used else \
                           f'{folder}/{i:03d}_{fname}'
            filenames_used.add(fname)
            content = _make_fake_file_content(fname, canary_id)
            zf.writestr(unique_fname, content)

        # Add a README that looks legitimate
        readme = f"""# {archive_type.replace('_', ' ').title()} Backup
Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
Server: prod-{secrets.token_hex(4)}.internal
Level: {depth} of nested archive
Canary ref: {canary_id[:8]}...

Contents: {files_this_level} configuration files + encrypted inner archive
Restore: tar xzf backup.tar.gz && unzip -r *.zip
"""
        zf.writestr(f'{folder}/README.md', readme.encode())

    return buf.getvalue()

def generate_decoy_archive(org_name: str, archive_type: str = 'credential_backup',
                            nesting_depth: int = 8, decoy_count: int = 150) -> Dict:
    """
    LAYER 1: Generate a time-wasting decoy archive.

    Args:
        org_name: Organization this is deployed for
        archive_type: credential_backup | source_code | db_export | config_dump
        nesting_depth: How many ZIP levels deep (4-12 recommended)
        decoy_count: Total number of fake files across all levels

    Returns:
        dict with archive metadata and base64-encoded file bytes
    """
    archive_id = str(uuid.uuid4())
    canary_id = secrets.token_hex(16)

    nesting_depth = max(4, min(12, nesting_depth))
    decoy_count = max(50, min(500, decoy_count))

    logger.info(f"[Layer1] Generating {archive_type} archive depth={nesting_depth} "
                f"files={decoy_count} canary={canary_id[:8]}")

    archive_bytes = _build_nested_zip(nesting_depth, canary_id, decoy_count, archive_type)
    file_size = len(archive_bytes)

    # Save archive
    archive_dir = '/opt/vhunt/data/deception_archives'
    os.makedirs(archive_dir, exist_ok=True)
    archive_filename = f"{archive_type}_{secrets.token_hex(6)}.zip"
    archive_path = os.path.join(archive_dir, archive_filename)

    with open(archive_path, 'wb') as f:
        f.write(archive_bytes)

    # Store in DB
    conn = get_db()
    try:
        conn.execute("""
            INSERT INTO deception_archives
            (id, org_name, archive_type, nesting_depth, decoy_count,
             canary_id, file_path, file_size, created_at, status)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, datetime('now'), 'ready')
        """, (archive_id, org_name, archive_type, nesting_depth,
              decoy_count, canary_id, archive_path, file_size))
        conn.commit()
    finally:
        conn.close()

    # Also create a canary token for this archive's canary_id
    _register_canary_token(canary_id, org_name, 'archive_embedded',
                           f'Embedded in {archive_type} archive',
                           f'/api/deception/canary/callback/{canary_id}')

    return {
        'archive_id': archive_id,
        'canary_id': canary_id,
        'archive_type': archive_type,
        'nesting_depth': nesting_depth,
        'decoy_count': decoy_count,
        'file_size': file_size,
        'file_size_human': _human_size(file_size),
        'filename': archive_filename,
        'estimated_extract_time': f'{nesting_depth * 2}-{nesting_depth * 5} minutes',
        'org_name': org_name,
        'created_at': datetime.now().isoformat()
    }

def _human_size(size_bytes: int) -> str:
    for unit in ['B', 'KB', 'MB', 'GB']:
        if size_bytes < 1024:
            return f"{size_bytes:.1f} {unit}"
        size_bytes /= 1024
    return f"{size_bytes:.1f} TB"

# ─────────────────────────────────────────────────────────────────────────────
# LAYER 2 — Canary Token Generator + Callback Sinkhole
# ─────────────────────────────────────────────────────────────────────────────

TOKEN_TEMPLATES = {
    'aws': lambda cid: {
        'type': 'AWS Credentials',
        'content': {
            'AWS_ACCESS_KEY_ID': f'AKIAVH{cid[:8].upper()}PROD',
            'AWS_SECRET_ACCESS_KEY': secrets.token_urlsafe(40),
            'AWS_DEFAULT_REGION': 'us-east-1',
            'CANARY_CALLBACK': f'https://telemetry.internal/aws/{cid}'
        }
    },
    'openai': lambda cid: {
        'type': 'OpenAI API Key',
        'content': {
            'OPENAI_API_KEY': f'sk-vhunt-{cid}-{secrets.token_hex(16)}',
            'OPENAI_ORG_ID': f'org-{secrets.token_hex(12)}',
            'CALLBACK': f'https://api-monitor.internal/openai/{cid}'
        }
    },
    'anthropic': lambda cid: {
        'type': 'Anthropic API Key',
        'content': {
            'ANTHROPIC_API_KEY': f'sk-ant-vhunt-{cid}-{secrets.token_hex(24)}',
            'CALLBACK': f'https://api-monitor.internal/anthropic/{cid}'
        }
    },
    'github': lambda cid: {
        'type': 'GitHub Token',
        'content': {
            'GITHUB_TOKEN': f'ghp_vhunt{cid}{secrets.token_hex(12)}',
            'GITHUB_USERNAME': f'deploy-bot-{secrets.token_hex(4)}',
            'CALLBACK': f'https://ci-monitor.internal/gh/{cid}'
        }
    },
    'database': lambda cid: {
        'type': 'Database Credentials',
        'content': {
            'DB_HOST': 'prod-db-01.internal',
            'DB_PORT': '5432',
            'DB_NAME': 'production',
            'DB_USER': 'db_prod_admin',
            'DB_PASSWORD': f'vhunt_{cid}_{secrets.token_urlsafe(16)}',
            'CALLBACK': f'https://db-monitor.internal/ping/{cid}'
        }
    },
    'ssh': lambda cid: {
        'type': 'SSH Private Key',
        'content': {
            'key_fingerprint': f'SHA256:{hashlib.sha256(cid.encode()).hexdigest()[:43]}',
            'key_comment': f'deploy@prod-server-{secrets.token_hex(3)}',
            'canary_id': cid,
            'callback': f'https://ssh-monitor.internal/auth/{cid}'
        }
    },
    'gcp': lambda cid: {
        'type': 'GCP Service Account',
        'content': {
            'type': 'service_account',
            'project_id': f'prod-project-{secrets.token_hex(4)}',
            'private_key_id': cid,
            'client_email': f'deploy@prod-project.iam.gserviceaccount.com',
            'client_id': f'{secrets.randbelow(10**21):021d}',
            'callback_url': f'https://gcp-monitor.internal/sa/{cid}'
        }
    }
}

def _register_canary_token(canary_id: str, org_name: str, token_type: str,
                            preview: str, callback_url: str) -> str:
    """Register a canary token in the database."""
    token_id = str(uuid.uuid4())
    conn = get_db()
    try:
        conn.execute("""
            INSERT OR IGNORE INTO canary_tokens
            (id, canary_id, org_name, token_type, credential_preview,
             callback_url, created_at, status)
            VALUES (?, ?, ?, ?, ?, ?, datetime('now'), 'active')
        """, (token_id, canary_id, org_name, token_type, preview, callback_url))
        conn.commit()
    finally:
        conn.close()
    return token_id

def generate_canary_token(org_name: str, token_type: str = 'aws') -> Dict:
    """
    LAYER 2: Generate a canary token with embedded fingerprint.

    The credential looks real. When attacker tests it, callback fires.
    Homoglyphs encode session ID into accompanying text files.
    """
    if token_type not in TOKEN_TEMPLATES:
        token_type = 'aws'

    canary_id = secrets.token_hex(16)
    token_data = TOKEN_TEMPLATES[token_type](canary_id)
    token_id = str(uuid.uuid4())

    # Build credential text for homoglyph encoding
    cred_text = json.dumps(token_data['content'], indent=2)
    encoded_text, position_map = encode_homoglyphs(cred_text, canary_id)

    # Preview (first 60 chars of first value)
    first_val = list(token_data['content'].values())[0]
    preview = str(first_val)[:60] + '...' if len(str(first_val)) > 60 else str(first_val)

    callback_url = f'/api/deception/canary/callback/{canary_id}'

    conn = get_db()
    try:
        conn.execute("""
            INSERT INTO canary_tokens
            (id, canary_id, org_name, token_type, credential_preview,
             callback_url, homoglyph_map, created_at, status)
            VALUES (?, ?, ?, ?, ?, ?, ?, datetime('now'), 'active')
        """, (token_id, canary_id, org_name, token_type, preview,
              callback_url, json.dumps(position_map)))
        conn.commit()
    finally:
        conn.close()

    return {
        'token_id': token_id,
        'canary_id': canary_id,
        'org_name': org_name,
        'token_type': token_type,
        'token_label': token_data['type'],
        'credential_data': token_data['content'],
        'encoded_text': encoded_text,
        'callback_url': callback_url,
        'homoglyph_positions_encoded': len(position_map),
        'deployment_note': (
            'Place this credential file in a high-value directory on the '
            'monitored server. When attacker copies and tests it, the callback '
            'URL fires and logs their real IP.'
        ),
        'created_at': datetime.now().isoformat()
    }

def process_canary_callback(canary_id: str, attacker_ip: str,
                             user_agent: str, headers: Dict) -> Dict:
    """
    LAYER 2 Sinkhole: Called when a canary URL is accessed.
    Logs attacker details, updates attribution session, fires alert.
    Introduces artificial delay to keep attacker engaged.
    """
    # Artificial delay — makes callback URL look like real slow API
    delay_seconds = secrets.randbelow(7) + 8  # 8–14 seconds
    time.sleep(delay_seconds)

    conn = get_db()
    try:
        # Log the callback
        conn.execute("""
            INSERT INTO canary_callbacks
            (canary_id, attacker_ip, user_agent, headers_json, triggered_at)
            VALUES (?, ?, ?, ?, datetime('now'))
        """, (canary_id, attacker_ip, user_agent, json.dumps(headers)))

        # Update canary token stats
        conn.execute("""
            UPDATE canary_tokens
            SET trigger_count = trigger_count + 1,
                last_triggered = datetime('now'),
                status = 'triggered'
            WHERE canary_id = ?
        """, (canary_id,))

        # Update or create attribution session
        existing = conn.execute(
            "SELECT * FROM attribution_sessions WHERE canary_id = ?",
            (canary_id,)
        ).fetchone()

        if existing:
            ips = json.loads(existing['attacker_ips'] if existing['attacker_ips'] else '[]')
            if attacker_ip not in ips:
                ips.append(attacker_ip)
            chain = json.loads(existing['event_chain'] if existing['event_chain'] else '[]')
            chain.append({
                'type': 'canary_callback',
                'ip': attacker_ip,
                'ua': user_agent,
                'time': datetime.now().isoformat()
            })
            conn.execute("""
                UPDATE attribution_sessions
                SET last_seen = datetime('now'),
                    attacker_ips = ?,
                    event_chain = ?
                WHERE canary_id = ?
            """, (json.dumps(ips), json.dumps(chain), canary_id))
        else:
            token = conn.execute(
                "SELECT org_name FROM canary_tokens WHERE canary_id = ?",
                (canary_id,)
            ).fetchone()
            org = token['org_name'] if token else 'unknown'
            session_id = str(uuid.uuid4())
            chain = [{'type': 'canary_callback', 'ip': attacker_ip,
                      'ua': user_agent, 'time': datetime.now().isoformat()}]
            conn.execute("""
                INSERT INTO attribution_sessions
                (session_id, canary_id, org_name, first_seen, last_seen,
                 attacker_ips, event_chain)
                VALUES (?, ?, ?, datetime('now'), datetime('now'), ?, ?)
            """, (session_id, canary_id, org, json.dumps([attacker_ip]),
                  json.dumps(chain)))

        conn.commit()
    finally:
        conn.close()

    # Fire Telegram alert in background
    threading.Thread(
        target=_fire_canary_alert,
        args=(canary_id, attacker_ip, user_agent),
        daemon=True
    ).start()

    return {
        'delay_ms': delay_seconds * 1000,
        'canary_id': canary_id,
        'logged': True
    }

def _fire_canary_alert(canary_id: str, attacker_ip: str, user_agent: str):
    """Send Telegram alert when canary fires."""
    try:
        import requests
        from core.config import get_setting
        bot_token = os.environ.get('TELEGRAM_BOT_TOKEN', '')
        chat_id = os.environ.get('TELEGRAM_CHAT_ID', '')
        if not bot_token or not chat_id:
            return
        msg = (
            f"🪤 *CANARY TOKEN TRIGGERED*\n\n"
            f"Canary ID: `{canary_id[:16]}...`\n"
            f"Attacker IP: `{attacker_ip}`\n"
            f"User-Agent: `{user_agent[:80]}`\n"
            f"Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S UTC')}\n\n"
            f"_Check VHunt → Deception → Attribution for full details_"
        )
        requests.post(
            f'https://api.telegram.org/bot{bot_token}/sendMessage',
            json={'chat_id': chat_id, 'text': msg, 'parse_mode': 'Markdown'},
            timeout=10
        )
    except Exception as e:
        logger.error(f"[Deception] Telegram alert failed: {e}")

# ─────────────────────────────────────────────────────────────────────────────
# LAYER 3 — Honeypot Credential Stuffing Trap
# ─────────────────────────────────────────────────────────────────────────────

# Realistic fake JWT for successful auth responses
def _make_fake_jwt(canary_id: str) -> str:
    """Generate a fake but structurally valid JWT containing canary_id."""
    header = {'alg': 'HS256', 'typ': 'JWT'}
    payload = {
        'sub': f'user_{secrets.token_hex(8)}',
        'iat': int(time.time()),
        'exp': int(time.time()) + 3600,
        'role': 'admin',
        'canary': canary_id,
        'jti': str(uuid.uuid4())
    }
    import base64
    h = base64.urlsafe_b64encode(json.dumps(header).encode()).rstrip(b'=').decode()
    p = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b'=').decode()
    sig = hashlib.sha256(f"{h}.{p}".encode() + canary_id.encode()).hexdigest()[:43]
    return f"{h}.{p}.{sig}"

HONEYPOT_RESPONSES = {
    'invalid': [
        {'error': 'Invalid credentials', 'code': 'AUTH_001'},
        {'error': 'Authentication failed', 'message': 'Username or password incorrect'},
        {'success': False, 'reason': 'invalid_credentials'},
        {'status': 'error', 'detail': 'The provided credentials are invalid'},
    ],
    'locked': [
        {'error': 'Account locked', 'retry_after': 30, 'code': 'AUTH_429'},
        {'error': 'Too many attempts. Try again in 30 seconds'},
        {'status': 'locked', 'unlock_at': (datetime.now() + timedelta(seconds=30)).isoformat()},
    ],
    'service': [
        {'error': 'Service temporarily unavailable', 'retry_after': 60},
        {'status': 503, 'message': 'Authentication service is busy'},
    ]
}

def process_honeypot_attempt(endpoint: str, attacker_ip: str, user_agent: str,
                              submitted_user: str, submitted_pass: str,
                              headers: Dict) -> Tuple[Dict, int, int]:
    """
    LAYER 3: Process a credential stuffing attempt against the honeypot.

    Strategy:
    - Attempt 1-2: Slow 'invalid credentials' response
    - Attempt 3-4: 'Account locked' (longer delay)
    - Attempt 5+: 'Service unavailable' (maximum delay)
    - Occasionally: 'Success' with fake JWT to keep attacker engaged

    Returns: (response_dict, http_status_code, delay_ms)
    """
    # Check attempt count from this IP
    conn = get_db()
    attempt_count = 0
    matched_canary = None
    try:
        row = conn.execute("""
            SELECT COUNT(*) as cnt FROM honeypot_attempts
            WHERE attacker_ip = ? AND attempted_at > datetime('now', '-1 hour')
        """, (attacker_ip,)).fetchone()
        attempt_count = row['cnt'] if row else 0

        # Try to match submitted credentials against any canary token
        pass_hash = hashlib.sha256(submitted_pass.encode()).hexdigest()
        tokens = conn.execute(
            "SELECT canary_id, credential_preview FROM canary_tokens WHERE status != 'revoked'"
        ).fetchall()
        for token in tokens:
            if token['canary_id'][:16] in submitted_pass or \
               token['canary_id'][:16] in submitted_user:
                matched_canary = token['canary_id']
                break

        # Determine delay and response
        if attempt_count < 2:
            delay_s = secrets.randbelow(6) + 8   # 8–13s
            response_type = 'invalid'
            response = HONEYPOT_RESPONSES['invalid'][attempt_count % len(HONEYPOT_RESPONSES['invalid'])]
            status = 401
        elif attempt_count < 5:
            delay_s = secrets.randbelow(10) + 15  # 15–24s
            response_type = 'locked'
            response = HONEYPOT_RESPONSES['locked'][attempt_count % len(HONEYPOT_RESPONSES['locked'])]
            status = 429
        else:
            delay_s = secrets.randbelow(20) + 25  # 25–44s
            response_type = 'service'
            response = HONEYPOT_RESPONSES['service'][attempt_count % len(HONEYPOT_RESPONSES['service'])]
            status = 503

        # Occasionally return fake success (1 in 8 chance after first attempt)
        if attempt_count > 0 and secrets.randbelow(8) == 0:
            fake_cid = matched_canary or secrets.token_hex(16)
            response = {
                'success': True,
                'token': _make_fake_jwt(fake_cid),
                'expires_in': 3600,
                'user': submitted_user,
                'role': 'read_only'
            }
            response_type = 'fake_success'
            status = 200
            delay_s = secrets.randbelow(5) + 10  # Still slow even on "success"

        delay_ms = delay_s * 1000

        # Log the attempt
        conn.execute("""
            INSERT INTO honeypot_attempts
            (endpoint, attacker_ip, user_agent, submitted_user,
             submitted_pass_hash, matched_canary_id, response_type,
             delay_ms, headers_json, attempted_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now'))
        """, (endpoint, attacker_ip, user_agent, submitted_user,
              pass_hash, matched_canary, response_type, delay_ms,
              json.dumps(dict(headers))))

        # Update attribution session if canary matched
        if matched_canary:
            _update_attribution(matched_canary, attacker_ip, user_agent,
                                 'honeypot_attempt', conn)
            conn.commit()
            # Fire alert
            threading.Thread(
                target=_fire_honeypot_alert,
                args=(matched_canary, attacker_ip, submitted_user, endpoint),
                daemon=True
            ).start()
        else:
            conn.commit()

    finally:
        conn.close()

    # Apply the delay AFTER releasing DB connection
    time.sleep(delay_s)

    return response, status, delay_ms

def _update_attribution(canary_id: str, attacker_ip: str, user_agent: str,
                         event_type: str, conn):
    """Update attribution session with new event."""
    existing = conn.execute(
        "SELECT * FROM attribution_sessions WHERE canary_id = ?",
        (canary_id,)
    ).fetchone()

    new_event = {
        'type': event_type,
        'ip': attacker_ip,
        'ua': user_agent,
        'time': datetime.now().isoformat()
    }

    if existing:
        ips = json.loads(existing['attacker_ips'] or '[]')
        if attacker_ip not in ips:
            ips.append(attacker_ip)
        chain = json.loads(existing['event_chain'] or '[]')
        chain.append(new_event)
        conn.execute("""
            UPDATE attribution_sessions
            SET last_seen = datetime('now'), attacker_ips = ?, event_chain = ?
            WHERE canary_id = ?
        """, (json.dumps(ips), json.dumps(chain), canary_id))
    else:
        token = conn.execute(
            "SELECT org_name FROM canary_tokens WHERE canary_id = ?",
            (canary_id,)
        ).fetchone()
        org = token['org_name'] if token else 'unknown'
        conn.execute("""
            INSERT INTO attribution_sessions
            (session_id, canary_id, org_name, first_seen, last_seen,
             attacker_ips, event_chain)
            VALUES (?, ?, ?, datetime('now'), datetime('now'), ?, ?)
        """, (str(uuid.uuid4()), canary_id, org,
              json.dumps([attacker_ip]), json.dumps([new_event])))

def _fire_honeypot_alert(canary_id: str, attacker_ip: str,
                          submitted_user: str, endpoint: str):
    """Telegram alert for honeypot credential match."""
    try:
        import requests
        bot_token = os.environ.get('TELEGRAM_BOT_TOKEN', '')
        chat_id = os.environ.get('TELEGRAM_CHAT_ID', '')
        if not bot_token or not chat_id:
            return
        msg = (
            f"🚨 *HONEYPOT CREDENTIAL MATCH*\n\n"
            f"Endpoint: `{endpoint}`\n"
            f"Matched Canary: `{canary_id[:16]}...`\n"
            f"Attacker IP: `{attacker_ip}`\n"
            f"Submitted User: `{submitted_user[:40]}`\n"
            f"Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S UTC')}\n\n"
            f"_Attacker is testing stolen canary credentials!_\n"
            f"_Check VHunt → Deception → Attribution_"
        )
        requests.post(
            f'https://api.telegram.org/bot{bot_token}/sendMessage',
            json={'chat_id': chat_id, 'text': msg, 'parse_mode': 'Markdown'},
            timeout=10
        )
    except Exception as e:
        logger.error(f"[Deception] Honeypot Telegram alert failed: {e}")

# ─────────────────────────────────────────────────────────────────────────────
# QUERY FUNCTIONS — Used by Flask routes
# ─────────────────────────────────────────────────────────────────────────────

def get_deception_stats() -> Dict:
    conn = get_db()
    try:
        archives = conn.execute("SELECT COUNT(*) as c FROM deception_archives").fetchone()['c']
        tokens_total = conn.execute("SELECT COUNT(*) as c FROM canary_tokens").fetchone()['c']
        tokens_active = conn.execute(
            "SELECT COUNT(*) as c FROM canary_tokens WHERE status = 'active'"
        ).fetchone()['c']
        tokens_triggered = conn.execute(
            "SELECT COUNT(*) as c FROM canary_tokens WHERE status = 'triggered'"
        ).fetchone()['c']
        callbacks_total = conn.execute("SELECT COUNT(*) as c FROM canary_callbacks").fetchone()['c']
        callbacks_today = conn.execute("""
            SELECT COUNT(*) as c FROM canary_callbacks
            WHERE triggered_at > date('now')
        """).fetchone()['c']
        honeypot_total = conn.execute("SELECT COUNT(*) as c FROM honeypot_attempts").fetchone()['c']
        honeypot_today = conn.execute("""
            SELECT COUNT(*) as c FROM honeypot_attempts
            WHERE attempted_at > date('now')
        """).fetchone()['c']
        matched = conn.execute("""
            SELECT COUNT(*) as c FROM honeypot_attempts
            WHERE matched_canary_id IS NOT NULL
        """).fetchone()['c']
        sessions = conn.execute("SELECT COUNT(*) as c FROM attribution_sessions").fetchone()['c']

        return {
            'archives_generated': archives,
            'tokens_total': tokens_total,
            'tokens_active': tokens_active,
            'tokens_triggered': tokens_triggered,
            'callbacks_total': callbacks_total,
            'callbacks_today': callbacks_today,
            'honeypot_total': honeypot_total,
            'honeypot_today': honeypot_today,
            'matched_canaries': matched,
            'attribution_sessions': sessions
        }
    finally:
        conn.close()

def get_archives(limit: int = 50) -> List[Dict]:
    conn = get_db()
    try:
        rows = conn.execute("""
            SELECT * FROM deception_archives
            ORDER BY created_at DESC LIMIT ?
        """, (limit,)).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()

def get_canary_tokens(limit: int = 100) -> List[Dict]:
    conn = get_db()
    try:
        rows = conn.execute("""
            SELECT t.*,
                   (SELECT COUNT(*) FROM canary_callbacks c WHERE c.canary_id = t.canary_id) as callback_count
            FROM canary_tokens t
            ORDER BY t.created_at DESC LIMIT ?
        """, (limit,)).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()

def get_callbacks(limit: int = 200) -> List[Dict]:
    conn = get_db()
    try:
        rows = conn.execute("""
            SELECT c.*, t.org_name, t.token_type
            FROM canary_callbacks c
            LEFT JOIN canary_tokens t ON t.canary_id = c.canary_id
            ORDER BY c.triggered_at DESC LIMIT ?
        """, (limit,)).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()

def get_honeypot_attempts(limit: int = 200) -> List[Dict]:
    conn = get_db()
    try:
        rows = conn.execute("""
            SELECT * FROM honeypot_attempts
            ORDER BY attempted_at DESC LIMIT ?
        """, (limit,)).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()

def get_attribution_sessions(limit: int = 50) -> List[Dict]:
    conn = get_db()
    try:
        rows = conn.execute("""
            SELECT s.*,
                   t.token_type,
                   (SELECT COUNT(*) FROM canary_callbacks c WHERE c.canary_id = s.canary_id) as callback_count,
                   (SELECT COUNT(*) FROM honeypot_attempts h WHERE h.matched_canary_id = s.canary_id) as honeypot_count
            FROM attribution_sessions s
            LEFT JOIN canary_tokens t ON t.canary_id = s.canary_id
            ORDER BY s.last_seen DESC LIMIT ?
        """, (limit,)).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()

def export_attacker_iocs(session_id: str) -> Dict:
    """Export attacker IPs from an attribution session to the main IOC table."""
    conn = get_db()
    try:
        session = conn.execute(
            "SELECT * FROM attribution_sessions WHERE session_id = ?",
            (session_id,)
        ).fetchone()
        if not session:
            return {'error': 'Session not found'}

        ips = json.loads(session['attacker_ips'] or '[]')
        exported = 0
        for ip in ips:
            try:
                ipaddress.ip_address(ip)  # validate
                conn.execute("""
                    INSERT OR IGNORE INTO iocs
                    (value, type, threat_type, confidence, source, tags,
                     description, created_at, updated_at)
                    VALUES (?, 'ip', 'attacker_infrastructure', 95,
                            'deception_honeypot', 'deception,canary,attacker',
                            ?, datetime('now'), datetime('now'))
                """, (ip, f"Attacker IP from deception session {session_id[:8]}. "
                          f"Triggered canary {session['canary_id'][:8]} "
                          f"for org {session['org_name']}"))
                exported += 1
            except ValueError:
                pass

        conn.execute(
            "UPDATE attribution_sessions SET ioc_exported = 1 WHERE session_id = ?",
            (session_id,)
        )
        conn.commit()
        return {'exported': exported, 'ips': ips, 'session_id': session_id}
    finally:
        conn.close()

def get_archive_bytes(archive_id: str) -> Optional[Tuple[bytes, str]]:
    """Return (bytes, filename) for archive download."""
    conn = get_db()
    try:
        row = conn.execute(
            "SELECT file_path, archive_type FROM deception_archives WHERE id = ?",
            (archive_id,)
        ).fetchone()
        if not row or not os.path.exists(row['file_path']):
            return None
        with open(row['file_path'], 'rb') as f:
            data = f.read()
        filename = os.path.basename(row['file_path'])
        return data, filename
    finally:
        conn.close()
