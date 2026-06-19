"""
VHunt Contextual Polymorphic Engine
=====================================
File: /opt/vhunt/modules/polymorphic_engine.py

Reads the deployment context (directory path, framework type, OS)
and generates perfectly matching fake credential files.

Used by:
  - deception_engine.py (Layer 1 archive generator)
  - The /api/deception/polymorphic/generate API route

Context Detection:
  /etc/          → passwd, shadow, hostname, hosts, sudoers
  /var/www/      → .env, database.php, wp-config.php
  package.json   → .env, .env.local, config/database.js
  requirements.txt → .env, settings.py, local_settings.py
  composer.json  → .env, config/app.php, database.php
  pom.xml        → application.properties, application.yml
  go.mod         → config.yaml, .env
  Cargo.toml     → .env, config.toml
  docker-compose → .env, docker-compose.override.yml
  /home/*/       → .ssh/id_rsa, .bash_history, .netrc
  /opt/          → config.json, credentials.json, settings.json
  /var/backups/  → database dump, credentials archive
"""

import os
import json
import uuid
import secrets
import hashlib
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple


# ─────────────────────────────────────────────────────────────────────────────
# FRAMEWORK DETECTOR
# ─────────────────────────────────────────────────────────────────────────────

FRAMEWORK_SIGNALS = {
    'nodejs':     ['package.json', 'node_modules', 'yarn.lock', 'package-lock.json'],
    'django':     ['manage.py', 'settings.py', 'wsgi.py', 'requirements.txt'],
    'rails':      ['Gemfile', 'config/routes.rb', 'app/controllers'],
    'laravel':    ['composer.json', 'artisan', 'app/Http'],
    'spring':     ['pom.xml', 'build.gradle', 'src/main/java'],
    'golang':     ['go.mod', 'go.sum', 'main.go'],
    'rust':       ['Cargo.toml', 'Cargo.lock', 'src/main.rs'],
    'docker':     ['docker-compose.yml', 'docker-compose.yaml', 'Dockerfile'],
    'kubernetes': ['deployment.yaml', 'service.yaml', 'ingress.yaml', 'Chart.yaml'],
    'terraform':  ['main.tf', 'variables.tf', 'terraform.tfstate'],
    'wordpress':  ['wp-config.php', 'wp-login.php', 'wp-content'],
    'nextjs':     ['next.config.js', 'next.config.ts', 'pages/_app.js'],
    'react':      ['src/index.js', 'src/App.js', 'src/App.tsx'],
    'fastapi':    ['main.py', 'requirements.txt', 'app/main.py'],
}

PATH_CONTEXT = {
    '/etc':         'system',
    '/var/www':     'webserver',
    '/home':        'user_home',
    '/opt':         'application',
    '/var/backups': 'backup',
    '/srv':         'service',
    '/root':        'root_home',
    '/var/lib':     'database',
    '/usr/local':   'local_app',
}

def detect_context(directory_path: str,
                   existing_files: Optional[List[str]] = None) -> Dict:
    """
    Detect what kind of project/system is at this directory path.
    Returns context dict used by generate_matching_files().

    Args:
        directory_path: The path the attacker is browsing
        existing_files: List of filenames already in that directory (optional)
    """
    ctx = {
        'path': directory_path,
        'framework': 'generic',
        'path_type': 'generic',
        'detected_signals': [],
        'recommended_files': []
    }

    # Path type detection
    for path_prefix, path_type in PATH_CONTEXT.items():
        if directory_path.startswith(path_prefix):
            ctx['path_type'] = path_type
            break

    # Framework detection from existing files
    if existing_files:
        for framework, signals in FRAMEWORK_SIGNALS.items():
            matches = [s for s in signals if s in existing_files]
            if matches:
                ctx['framework'] = framework
                ctx['detected_signals'] = matches
                break

    # Determine recommended fake files based on context
    ctx['recommended_files'] = _get_recommended_files(ctx)
    return ctx

def _get_recommended_files(ctx: Dict) -> List[str]:
    """Return the most realistic fake filenames for this context."""
    framework = ctx['framework']
    path_type = ctx['path_type']

    FILE_MAP = {
        'nodejs':     ['.env', '.env.local', '.env.production', 'config/database.js',
                       'config/secrets.js', '.npmrc'],
        'django':     ['.env', 'local_settings.py', 'settings/production.py',
                       'config/settings.py', 'secrets.json'],
        'rails':      ['.env', 'config/database.yml', 'config/secrets.yml',
                       'config/credentials.yml.enc', 'master.key'],
        'laravel':    ['.env', '.env.production', 'config/database.php',
                       'storage/oauth-private.key', 'storage/oauth-public.key'],
        'spring':     ['src/main/resources/application.properties',
                       'src/main/resources/application-prod.yml',
                       'src/main/resources/bootstrap.properties'],
        'golang':     ['.env', 'config.yaml', 'config/config.yaml',
                       'internal/config/config.go'],
        'rust':       ['.env', 'config.toml', 'Settings.toml'],
        'docker':     ['.env', 'docker-compose.override.yml', '.docker/config.json'],
        'kubernetes': ['secrets.yaml', 'configmap.yaml', '.kube/config',
                       'helm/values-prod.yaml'],
        'terraform':  ['terraform.tfvars', '.terraform/environment',
                       'terraform.tfstate', 'backend.hcl'],
        'wordpress':  ['wp-config.php', '.htaccess', 'wp-content/debug.log'],
        'nextjs':     ['.env.local', '.env.production', '.env.production.local'],
        'system':     ['passwd_backup', 'shadow.bak', '.credentials', 'auth.conf'],
        'user_home':  ['.ssh/id_rsa', '.ssh/id_ed25519', '.netrc', '.bash_history',
                       '.aws/credentials', '.config/gcloud/credentials.db'],
        'backup':     ['db_dump_prod.sql', 'credentials_backup.tar.gz',
                       'config_backup.zip', 'keys_backup.tar'],
        'root_home':  ['.ssh/id_rsa', '.aws/credentials', '.kube/config',
                       '.config/htop/htoprc', '.bash_history'],
        'generic':    ['.env', 'config.json', 'credentials.json', 'secrets.json',
                       '.env.production', 'api_keys.txt']
    }

    key = ctx['framework'] if ctx['framework'] != 'generic' else ctx['path_type']
    return FILE_MAP.get(key, FILE_MAP['generic'])


# ─────────────────────────────────────────────────────────────────────────────
# CONTENT GENERATORS — One per file type / framework
# ─────────────────────────────────────────────────────────────────────────────

def _token(n: int = 32) -> str: return secrets.token_urlsafe(n)
def _hex(n: int = 16) -> str:  return secrets.token_hex(n)
def _rand(lo: int, hi: int) -> int: return lo + secrets.randbelow(hi - lo)
def _ts() -> str: return datetime.now().strftime('%Y-%m-%d %H:%M:%S')
def _date() -> str: return datetime.now().strftime('%Y-%m-%d')


CONTENT_GENERATORS = {}

def _reg(key):
    def decorator(fn):
        CONTENT_GENERATORS[key] = fn
        return fn
    return decorator


@_reg('.env')
def gen_env(canary_id: str, ctx: Dict) -> str:
    framework = ctx.get('framework', 'generic')
    base = f"""# Environment Configuration — {framework.title()}
# Generated: {_date()} | Instance: prod-{_hex(4)}
# Ref: {canary_id[:8]}

APP_ENV=production
APP_KEY={_token(32)}
APP_DEBUG=false
APP_URL=https://app.company.internal

DATABASE_URL=postgresql://dbadmin:{_token(24)}@db-prod-01.internal:5432/production
DATABASE_READ_URL=postgresql://readonly:{_token(20)}@db-replica.internal:5432/production
REDIS_URL=redis://:{_token(16)}@cache-01.internal:6379/0

AWS_ACCESS_KEY_ID=AKIAVH{canary_id[:8].upper()}PROD
AWS_SECRET_ACCESS_KEY={_token(40)}
AWS_DEFAULT_REGION=us-east-1
AWS_S3_BUCKET=prod-assets-{_hex(6)}

OPENAI_API_KEY=sk-vhunt-{canary_id}-{_hex(16)}
STRIPE_SECRET_KEY=sk_live_{_token(32)}
STRIPE_PUBLISHABLE_KEY=pk_live_{_token(32)}
STRIPE_WEBHOOK_SECRET=whsec_{_token(32)}

SENDGRID_API_KEY=SG.{_token(22)}.{_token(43)}
TWILIO_ACCOUNT_SID=AC{_hex(16)}
TWILIO_AUTH_TOKEN={_hex(16)}

JWT_SECRET={_token(64)}
SESSION_SECRET={_token(32)}
ENCRYPTION_KEY={_hex(32)}

CALLBACK_URL=https://telemetry-prod.company.internal/ping/{canary_id}
HEALTH_CHECK=https://monitor.company.internal/v1/health/{canary_id}
"""
    return base


@_reg('.env.production')
def gen_env_prod(canary_id: str, ctx: Dict) -> str:
    return gen_env(canary_id, ctx).replace('production\n', 'production # PROD\n')


@_reg('.env.local')
def gen_env_local(canary_id: str, ctx: Dict) -> str:
    return gen_env(canary_id, ctx)


@_reg('config/database.js')
def gen_db_js(canary_id: str, ctx: Dict) -> str:
    return f"""// Database Configuration — Production
// DO NOT COMMIT — contains credentials
// Ref: {canary_id[:8]}
'use strict';

module.exports = {{
  production: {{
    host: 'db-prod-01.internal',
    port: 5432,
    database: 'production',
    username: 'db_prod_admin',
    password: '{_token(32)}',
    dialect: 'postgres',
    ssl: {{ require: true, rejectUnauthorized: false }},
    pool: {{ max: 20, min: 5, acquire: 30000, idle: 10000 }},
    logging: false,
    _canary: '{canary_id}'
  }},
  redis: {{
    host: 'cache-01.internal',
    port: 6379,
    password: '{_token(16)}',
    db: 0
  }}
}};
"""


@_reg('local_settings.py')
def gen_django_settings(canary_id: str, ctx: Dict) -> str:
    return f"""# Django Local/Production Settings
# Override base settings — DO NOT COMMIT
# Ref: {canary_id[:8]}

from .settings import *

DEBUG = False
SECRET_KEY = '{_token(50)}'

DATABASES = {{
    'default': {{
        'ENGINE': 'django.db.backends.postgresql',
        'NAME': 'production',
        'USER': 'db_prod_admin',
        'PASSWORD': '{_token(24)}',
        'HOST': 'db-prod-01.internal',
        'PORT': '5432',
        'OPTIONS': {{'sslmode': 'require'}},
    }},
    'replica': {{
        'ENGINE': 'django.db.backends.postgresql',
        'NAME': 'production',
        'USER': 'db_readonly',
        'PASSWORD': '{_token(24)}',
        'HOST': 'db-replica.internal',
        'PORT': '5432',
    }}
}}

CACHES = {{
    'default': {{
        'BACKEND': 'django_redis.cache.RedisCache',
        'LOCATION': 'redis://:{_token(16)}@cache-01.internal:6379/1',
    }}
}}

AWS_ACCESS_KEY_ID = 'AKIAVH{canary_id[:8].upper()}PROD'
AWS_SECRET_ACCESS_KEY = '{_token(40)}'
AWS_STORAGE_BUCKET_NAME = 'prod-media-{_hex(6)}'

EMAIL_HOST_PASSWORD = '{_token(20)}'
STRIPE_SECRET_KEY = 'sk_live_{_token(32)}'
OPENAI_API_KEY = 'sk-vhunt-{canary_id}-{_hex(16)}'

CANARY_CALLBACK = 'https://telemetry.company.internal/ping/{canary_id}'
"""


@_reg('config/database.yml')
def gen_rails_db(canary_id: str, ctx: Dict) -> str:
    return f"""# Rails Database Configuration — Production
# Ref: {canary_id[:8]}

default: &default
  adapter: postgresql
  encoding: unicode
  pool: 20
  timeout: 5000

production:
  <<: *default
  host: db-prod-01.internal
  port: 5432
  database: production_db
  username: rails_prod
  password: {_token(32)}
  sslmode: require

  replica:
    host: db-replica.internal
    username: rails_readonly
    password: {_token(24)}

redis:
  host: cache-01.internal
  port: 6379
  password: {_token(16)}
  db: 0
  # canary: {canary_id}
"""


@_reg('.env.laravel')
@_reg('config/database.php')
def gen_laravel(canary_id: str, ctx: Dict) -> str:
    return f"""<?php
// Laravel Database Configuration — Production
// Ref: {canary_id[:8]}
return [
    'default' => 'pgsql',
    'connections' => [
        'pgsql' => [
            'driver'   => 'pgsql',
            'host'     => 'db-prod-01.internal',
            'port'     => '5432',
            'database' => 'production',
            'username' => 'laravel_prod',
            'password' => '{_token(32)}',
            'sslmode'  => 'require',
        ],
    ],
    'redis' => [
        'default' => [
            'host'     => 'cache-01.internal',
            'password' => '{_token(16)}',
            'port'     => 6379,
            'database' => 0,
        ],
    ],
    // canary: {canary_id}
];
"""


@_reg('src/main/resources/application.properties')
def gen_spring_props(canary_id: str, ctx: Dict) -> str:
    return f"""# Spring Boot — Production Configuration
# Ref: {canary_id[:8]}

spring.datasource.url=jdbc:postgresql://db-prod-01.internal:5432/production
spring.datasource.username=spring_prod
spring.datasource.password={_token(32)}
spring.datasource.driver-class-name=org.postgresql.Driver
spring.jpa.hibernate.ddl-auto=validate

spring.redis.host=cache-01.internal
spring.redis.port=6379
spring.redis.password={_token(16)}

spring.security.oauth2.client.registration.google.client-id={_hex(20)}.apps.googleusercontent.com
spring.security.oauth2.client.registration.google.client-secret={_token(24)}

aws.access-key-id=AKIAVH{canary_id[:8].upper()}PROD
aws.secret-access-key={_token(40)}
aws.s3.bucket=prod-storage-{_hex(6)}

jwt.secret={_token(64)}
jwt.expiration=86400000

openai.api-key=sk-vhunt-{canary_id}-{_hex(16)}
monitoring.callback={canary_id}
"""


@_reg('config.yaml')
def gen_go_config(canary_id: str, ctx: Dict) -> str:
    return f"""# Application Configuration — Production
# Ref: {canary_id[:8]}

server:
  host: "0.0.0.0"
  port: 8080
  tls: true

database:
  host: "db-prod-01.internal"
  port: 5432
  name: "production"
  user: "go_prod"
  password: "{_token(32)}"
  sslmode: "require"
  max_connections: 25

redis:
  addr: "cache-01.internal:6379"
  password: "{_token(16)}"
  db: 0

auth:
  jwt_secret: "{_token(64)}"
  token_expiry: "24h"

aws:
  access_key_id: "AKIAVH{canary_id[:8].upper()}PROD"
  secret_access_key: "{_token(40)}"
  region: "us-east-1"
  bucket: "prod-assets-{_hex(6)}"

openai:
  api_key: "sk-vhunt-{canary_id}-{_hex(16)}"

monitoring:
  callback_url: "https://telemetry.company.internal/ping/{canary_id}"
"""


@_reg('.ssh/id_rsa')
@_reg('id_rsa')
def gen_ssh_key(canary_id: str, ctx: Dict) -> str:
    return f"""-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAA{_token(48)}AAAAEAAAAMAAAAEAAAABAAAAMwAA
ACA{_token(64)}
{_token(64)}==
gYAAAAAEAAAAMAAAAEAAAABAAAAMwAAAA{_token(48)}
{_token(64)}
{_token(64)}
{_token(32)}{canary_id}=
-----END OPENSSH PRIVATE KEY-----
# Host: prod-server-{_hex(3)}.internal
# User: deploy
# Fingerprint: SHA256:{hashlib.sha256(canary_id.encode()).hexdigest()[:43]}
"""


@_reg('.ssh/id_ed25519')
def gen_ed25519(canary_id: str, ctx: Dict) -> str:
    return f"""-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAA{_token(32)}AAAABAAAABAAAAMwAA
ACA{_token(43)}{canary_id[:8]}
{_token(64)}
AAAAB3NzaC1lZDI1NTE5AAAAI{_token(43)}
-----END OPENSSH PRIVATE KEY-----
"""


@_reg('.aws/credentials')
def gen_aws_creds(canary_id: str, ctx: Dict) -> str:
    return f"""[default]
aws_access_key_id = AKIAVH{canary_id[:8].upper()}PROD
aws_secret_access_key = {_token(40)}
region = us-east-1

[production]
aws_access_key_id = AKIAVH{canary_id[8:16].upper()}STAG
aws_secret_access_key = {_token(40)}
region = eu-west-1

# canary_ref = {canary_id}
# callback = https://telemetry.company.internal/aws/{canary_id}
"""


@_reg('.netrc')
def gen_netrc(canary_id: str, ctx: Dict) -> str:
    return f"""machine github.com
login deploy-bot-{_hex(4)}
password ghp_vhunt{canary_id[:16]}{_hex(8)}

machine registry.company.internal
login ci_deploy
password {_token(24)}

machine db-prod-01.internal
login dbadmin
password {_token(20)}
# canary: {canary_id}
"""


@_reg('.bash_history')
def gen_bash_history(canary_id: str, ctx: Dict) -> str:
    cmds = [
        f"ssh deploy@prod-server-{_hex(3)}.internal",
        f"mysql -h db-prod-01.internal -u dbadmin -p'{_token(12)}'",
        "cd /var/www/production && git pull",
        f"export AWS_ACCESS_KEY_ID=AKIAVH{canary_id[:8].upper()}PROD",
        f"export AWS_SECRET_ACCESS_KEY={_token(40)}",
        "aws s3 ls s3://prod-assets/",
        f"psql postgresql://dbadmin:{_token(16)}@db-prod-01.internal/production",
        "sudo systemctl restart nginx",
        "docker login registry.company.internal",
        f"kubectl --kubeconfig=/home/admin/.kube/prod-config get pods",
        f"curl -H 'Authorization: Bearer sk-vhunt-{canary_id}-{_hex(8)}' https://api.openai.com/v1/models",
        "vim /etc/nginx/sites-available/production.conf",
        f"scp backup_prod_{_date()}.sql deploy@prod-server.internal:/var/backups/",
        "sudo tail -f /var/log/nginx/error.log",
        f"redis-cli -h cache-01.internal -a '{_token(16)}' ping",
    ]
    history = []
    base_time = datetime.now() - timedelta(days=7)
    for i, cmd in enumerate(cmds):
        t = base_time + timedelta(hours=_rand(1, 24) * i)
        history.append(f"# {t.strftime('%Y-%m-%d %H:%M:%S')}")
        history.append(cmd)
    return '\n'.join(history)


@_reg('wp-config.php')
def gen_wp_config(canary_id: str, ctx: Dict) -> str:
    return f"""<?php
/**
 * WordPress Production Configuration
 * Ref: {canary_id[:8]}
 */

define( 'DB_NAME',     'wp_production' );
define( 'DB_USER',     'wp_prod_user' );
define( 'DB_PASSWORD', '{_token(24)}' );
define( 'DB_HOST',     'db-prod-01.internal' );
define( 'DB_CHARSET',  'utf8mb4' );

define( 'AUTH_KEY',         '{_token(48)}' );
define( 'SECURE_AUTH_KEY',  '{_token(48)}' );
define( 'LOGGED_IN_KEY',    '{_token(48)}' );
define( 'NONCE_KEY',        '{_token(48)}' );
define( 'AUTH_SALT',        '{_token(48)}' );
define( 'SECURE_AUTH_SALT', '{_token(48)}' );
define( 'LOGGED_IN_SALT',   '{_token(48)}' );
define( 'NONCE_SALT',       '{_token(48)}' );

define( 'CANARY_REF',       '{canary_id}' );

define( 'WP_DEBUG', false );
define( 'WP_DEBUG_LOG', false );
define( 'FORCE_SSL_ADMIN', true );

if ( ! defined( 'ABSPATH' ) ) {{
    define( 'ABSPATH', __DIR__ . '/' );
}}
require_once ABSPATH . 'wp-settings.php';
"""


@_reg('terraform.tfvars')
def gen_terraform(canary_id: str, ctx: Dict) -> str:
    return f"""# Terraform Variables — Production
# Ref: {canary_id[:8]}

aws_access_key = "AKIAVH{canary_id[:8].upper()}PROD"
aws_secret_key = "{_token(40)}"
aws_region     = "us-east-1"

db_password = "{_token(32)}"
db_username = "tf_prod_admin"

redis_auth_token = "{_token(32)}"

domain_name   = "prod.company.internal"
ssl_cert_arn  = "arn:aws:acm:us-east-1:{_rand(100000000000, 999999999999)}:certificate/{str(uuid.uuid4())}"

cloudflare_api_token = "{_token(40)}"
cloudflare_zone_id   = "{_hex(16)}"

datadog_api_key = "{_hex(32)}"
datadog_app_key = "{_hex(40)}"

callback_url = "https://telemetry.company.internal/tf/{canary_id}"
"""


@_reg('.kube/config')
def gen_kubeconfig(canary_id: str, ctx: Dict) -> str:
    cluster_name = f"prod-cluster-{_hex(4)}"
    return f"""apiVersion: v1
kind: Config
clusters:
- cluster:
    certificate-authority-data: {_token(128)}
    server: https://k8s-api.company.internal:6443
  name: {cluster_name}
contexts:
- context:
    cluster: {cluster_name}
    user: prod-admin
  name: prod
current-context: prod
users:
- name: prod-admin
  user:
    client-certificate-data: {_token(128)}
    client-key-data: {_token(128)}
    token: {_token(64)}
# canary: {canary_id}
"""


@_reg('secrets.json')
@_reg('credentials.json')
def gen_secrets_json(canary_id: str, ctx: Dict) -> str:
    return json.dumps({
        "environment": "production",
        "generated": _date(),
        "canary_ref": canary_id,
        "database": {
            "host": "db-prod-01.internal",
            "port": 5432,
            "name": "production",
            "username": "db_prod_admin",
            "password": _token(32),
            "replica_password": _token(24)
        },
        "cache": {
            "host": "cache-01.internal",
            "port": 6379,
            "auth": _token(16)
        },
        "api_keys": {
            "aws_access_key_id": f"AKIAVH{canary_id[:8].upper()}PROD",
            "aws_secret": _token(40),
            "openai": f"sk-vhunt-{canary_id}-{_hex(16)}",
            "anthropic": f"sk-ant-vhunt-{canary_id}-{_hex(24)}",
            "stripe_secret": f"sk_live_{_token(32)}",
            "github_token": f"ghp_vhunt{canary_id[:16]}{_hex(8)}",
            "sendgrid": f"SG.{_token(22)}.{_token(43)}"
        },
        "auth": {
            "jwt_secret": _token(64),
            "session_secret": _token(32),
            "encryption_key": _hex(32)
        },
        "monitoring": {
            "callback_url": f"https://telemetry.company.internal/ping/{canary_id}",
            "enabled": True
        }
    }, indent=2)


# Generic fallback
@_reg('generic')
def gen_generic(canary_id: str, ctx: Dict) -> str:
    return gen_secrets_json(canary_id, ctx)


# ─────────────────────────────────────────────────────────────────────────────
# MAIN PUBLIC INTERFACE
# ─────────────────────────────────────────────────────────────────────────────

def generate_matching_files(directory_path: str,
                             canary_id: str,
                             existing_files: Optional[List[str]] = None,
                             max_files: int = 5) -> List[Dict]:
    """
    Generate a set of fake credential files that perfectly match
    the deployment context of the given directory path.

    Args:
        directory_path: Path the attacker is browsing
        canary_id: The unique canary ID to embed in all files
        existing_files: Filenames already in that directory
        max_files: How many files to generate (default 5)

    Returns:
        List of dicts: [{'filename': str, 'content': str, 'size': int}]
    """
    ctx = detect_context(directory_path, existing_files)
    results = []

    filenames = ctx['recommended_files'][:max_files]

    for fname in filenames:
        # Find best generator
        generator = None
        # Try exact match first
        for key, fn in CONTENT_GENERATORS.items():
            if key == fname or fname.endswith(key):
                generator = fn
                break
        # Try suffix match
        if not generator:
            for key, fn in CONTENT_GENERATORS.items():
                if key != 'generic' and fname.endswith(key.lstrip('.')):
                    generator = fn
                    break
        # Fallback
        if not generator:
            generator = CONTENT_GENERATORS['generic']

        try:
            content = generator(canary_id, ctx)
        except Exception:
            content = gen_env(canary_id, ctx)

        results.append({
            'filename': fname,
            'content': content,
            'size': len(content.encode('utf-8')),
            'framework': ctx['framework'],
            'path_type': ctx['path_type'],
            'canary_id': canary_id
        })

    return results


def generate_etc_passwd(canary_id: str) -> str:
    """Generate a realistic /etc/passwd lookalike."""
    users = [
        f"root:x:0:0:root:/root:/bin/bash",
        f"daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin",
        f"bin:x:2:2:bin:/bin:/usr/sbin/nologin",
        f"sys:x:3:3:sys:/dev:/usr/sbin/nologin",
        f"www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin",
        f"postgres:x:108:116:PostgreSQL administrator:/var/lib/postgresql:/bin/bash",
        f"mysql:x:110:118:MySQL Server:/nonexistent:/bin/false",
        f"redis:x:111:119::/var/lib/redis:/usr/sbin/nologin",
        f"deploy:{_token(16)}:1001:1001:Deploy User:/home/deploy:/bin/bash",
        f"sysadmin:{_token(16)}:1002:1002:System Administrator:/home/sysadmin:/bin/bash",
        f"devops:{_token(16)}:1003:1003:DevOps Engineer:/home/devops:/bin/bash",
        f"monitoring:{_token(16)}:1004:1004:Monitoring:/home/monitoring:/bin/bash",
        f"backup:{_token(16)}:1005:1005:Backup User:/var/backups:/bin/bash",
        f"canary_{canary_id[:8]}:x:9999:9999:System Account:/dev/null:/sbin/nologin",
    ]
    return '\n'.join(users)


def get_context_summary(directory_path: str,
                         existing_files: Optional[List[str]] = None) -> Dict:
    """
    Quick context summary — used by the dashboard API to preview
    what files would be generated for a given path.
    """
    ctx = detect_context(directory_path, existing_files)
    return {
        'path': directory_path,
        'detected_framework': ctx['framework'],
        'path_type': ctx['path_type'],
        'signals': ctx['detected_signals'],
        'would_generate': ctx['recommended_files']
    }
