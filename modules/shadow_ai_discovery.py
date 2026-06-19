"""
VHunt Shadow AI Discovery
==========================
File: /opt/vhunt/modules/shadow_ai_discovery.py

Scans internet for exposed AI infrastructure:
  - Unauthenticated LLM APIs (Ollama, LiteLLM, OpenWebUI)
  - Open vector databases (Weaviate, Qdrant, Chroma, Milvus)
  - Exposed MCP servers
  - AI model endpoints with no auth

Sources: FOFA (configured) + ZoomEye (configured) + active HTTP probing
"""

import sys, json, logging, threading
from datetime import datetime
from typing import Dict, List, Optional

sys.path.insert(0, '/opt/vhunt/modules')
sys.path.insert(0, '/opt/vhunt/web')

from ai_intel_collector import (
    zoomeye_search, http_probe, check_auth_required,
    send_alert, get_db, content_hash, _rate_limit
)

logger = logging.getLogger(__name__)

# ── FOFA Queries for AI assets ────────────────────────────────────────
FOFA_AI_QUERIES = [
    ('title="Ollama"',                          'ollama_llm',      'Local LLM API (Ollama)'),
    ('title="Open WebUI"',                      'open_webui',      'OpenWebUI LLM Frontend'),
    ('title="LiteLLM"',                         'litellm',         'LiteLLM Proxy'),
    ('body="Text Generation Web UI"',           'oobabooga',       'Text Generation WebUI (oobabooga)'),
    ('title="Gradio"',                          'gradio',          'Gradio ML Demo'),
    ('body="/v1/chat/completions" && port="8080"','openai_compat',  'OpenAI-compatible API'),
    ('body="weaviate" && port="8080"',          'weaviate',        'Weaviate Vector Database'),
    ('body="qdrant" && port="6333"',            'qdrant',          'Qdrant Vector Database'),
    ('title="Chroma" && port="8000"',           'chromadb',        'ChromaDB Vector Database'),
    ('title="Milvus"',                          'milvus',          'Milvus Vector Database'),
    ('body="mcp" && body="tools"',              'mcp_server',      'MCP Server (Model Context Protocol)'),
    ('body="LocalAI"',                          'localai',         'LocalAI Endpoint'),
    ('title="Stable Diffusion"',                'stable_diffusion','Stable Diffusion WebUI'),
    ('body="vllm" && port="8000"',              'vllm',            'vLLM Inference Server'),
    ('body="triton" && body="inference"',       'triton_inference', 'Triton Inference Server'),
    ('title="AnythingLLM"',                     'anythingllm',     'AnythingLLM Instance'),
    ('title="Jan" && body="models"',            'jan_ai',          'Jan AI Desktop Server'),
    ('body="lm_studio" || title="LM Studio"',   'lm_studio',       'LM Studio Server'),
]

ZOOMEYE_AI_QUERIES = [
    ('ollama port:11434',         'ollama_llm'),
    ('weaviate port:8080',        'weaviate'),
    ('qdrant port:6333',          'qdrant'),
    ('gradio app:gradio',         'gradio'),
    ('vllm port:8000',            'vllm'),
]


def init_tables():
    conn = get_db()
    try:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS shadow_ai_assets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                asset_type TEXT NOT NULL,
                asset_label TEXT,
                ip TEXT NOT NULL,
                port TEXT,
                endpoint_url TEXT,
                service_name TEXT,
                auth_required INTEGER DEFAULT 1,
                model_exposed TEXT,
                version TEXT,
                country TEXT,
                fofa_query TEXT,
                http_title TEXT,
                response_preview TEXT,
                risk_level TEXT DEFAULT 'HIGH',
                risk_score REAL DEFAULT 7.0,
                first_seen TEXT DEFAULT (datetime('now')),
                last_checked TEXT DEFAULT (datetime('now')),
                status TEXT DEFAULT 'new',
                notified INTEGER DEFAULT 0,
                UNIQUE(ip, port, asset_type)
            );
            CREATE INDEX IF NOT EXISTS idx_saa_risk
                ON shadow_ai_assets(risk_level);
            CREATE INDEX IF NOT EXISTS idx_saa_type
                ON shadow_ai_assets(asset_type);
            CREATE INDEX IF NOT EXISTS idx_saa_auth
                ON shadow_ai_assets(auth_required);
        """)
        conn.commit()
        logger.info('[ShadowAI] Tables initialized')
    except Exception as e:
        logger.error(f'[ShadowAI] Table init error: {e}')
    finally:
        conn.close()


def _score_asset(asset_type: str, auth_required: bool,
                 model_exposed: str = '') -> tuple:
    """Return (risk_score, risk_level)."""
    score = 5.0
    if not auth_required:
        score += 3.0
    if any(t in asset_type for t in ['vector_db', 'weaviate', 'qdrant', 'chroma']):
        score += 1.0  # RAG data exposed
    if 'mcp_server' in asset_type:
        score += 1.5  # tool access
    if model_exposed and model_exposed != 'unknown':
        score += 0.5  # active model loaded

    score = min(10.0, round(score, 1))
    if score >= 8.5:   level = 'CRITICAL'
    elif score >= 6.5: level = 'HIGH'
    elif score >= 4.0: level = 'MEDIUM'
    else:              level = 'LOW'
    return score, level


def _enumerate_models(ip: str, port: str,
                       asset_type: str) -> str:
    """Try to enumerate loaded models from the API."""
    endpoints = {
        'ollama_llm':  '/api/tags',
        'litellm':     '/v1/models',
        'openai_compat':'/v1/models',
        'vllm':        '/v1/models',
        'localai':     '/v1/models',
    }
    path = endpoints.get(asset_type, '/v1/models')
    try:
        import requests
        r = requests.get(
            f'http://{ip}:{port}{path}',
            timeout=5, verify=False
        )
        if r.status_code == 200:
            data = r.json()
            # Ollama format
            models = data.get('models', data.get('data', []))
            names = []
            for m in models[:3]:
                if isinstance(m, dict):
                    names.append(m.get('name', m.get('id', '')))
                elif isinstance(m, str):
                    names.append(m)
            return ', '.join(names[:3]) if names else 'unknown'
    except Exception:
        pass
    return 'unknown'


def _upsert_asset(data: Dict):
    conn = get_db()
    try:
        existing = conn.execute(
            'SELECT id FROM shadow_ai_assets WHERE ip=? AND port=? AND asset_type=?',
            (data['ip'], data['port'], data['asset_type'])
        ).fetchone()
        if existing:
            conn.execute("""
                UPDATE shadow_ai_assets SET
                    auth_required=?, model_exposed=?, http_title=?,
                    response_preview=?, risk_level=?, risk_score=?,
                    last_checked=datetime('now')
                WHERE id=?
            """, (data['auth_required'], data['model_exposed'],
                  data['http_title'], data['response_preview'],
                  data['risk_level'], data['risk_score'], existing['id']))
        else:
            conn.execute("""
                INSERT OR IGNORE INTO shadow_ai_assets
                (asset_type, asset_label, ip, port, endpoint_url,
                 service_name, auth_required, model_exposed, country,
                 fofa_query, http_title, response_preview, risk_level,
                 risk_score, first_seen, last_checked, status)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,datetime('now'),datetime('now'),'new')
            """, (
                data['asset_type'], data['asset_label'], data['ip'],
                data['port'], data['endpoint_url'], data['service_name'],
                data['auth_required'], data['model_exposed'],
                data.get('country', ''), data.get('fofa_query', ''),
                data['http_title'], data['response_preview'],
                data['risk_level'], data['risk_score'],
            ))
        conn.commit()
    except Exception as e:
        logger.debug(f'[ShadowAI] DB upsert error: {e}')
    finally:
        conn.close()


def _process_fofa_result(result: Dict, query: str,
                          asset_type: str, label: str) -> Dict:
    ip    = result.get('ip', '')
    port  = result.get('port', '80')
    title = result.get('title', '')
    country = result.get('country', '')

    # Active probe
    probe = http_probe(ip, port)
    auth  = probe.get('auth_required', True) or not probe.get('reachable', False)

    # Try model enumeration if no auth
    models = 'unknown'
    if not auth and probe.get('reachable'):
        models = _enumerate_models(ip, port, asset_type)

    score, level = _score_asset(asset_type, auth, models)

    return {
        'asset_type':      asset_type,
        'asset_label':     label,
        'ip':              ip,
        'port':            str(port),
        'endpoint_url':    f'http://{ip}:{port}',
        'service_name':    label,
        'auth_required':   1 if auth else 0,
        'model_exposed':   models,
        'country':         country,
        'fofa_query':      query,
        'http_title':      probe.get('title', title)[:200],
        'response_preview': probe.get('response_preview', '')[:300],
        'risk_level':      level,
        'risk_score':      score,
    }


def run_scan() -> Dict:
    logger.info('[ShadowAI] Starting scan...')
    summary = {
        'scanned_at': datetime.now().isoformat(),
        'new_assets': 0, 'critical': 0, 'high': 0,
        'sources': {'fofa': 0, 'zoomeye': 0}
    }

    # FOFA scan
    for query, asset_type, label in FOFA_AI_QUERIES:
        try:
            results = fofa_search(query, size=20)
            for r in results:
                data = _process_fofa_result(r, query, asset_type, label)
                _upsert_asset(data)
                summary['sources']['fofa'] += 1
                if data['risk_level'] == 'CRITICAL':
                    summary['critical'] += 1
                    _fire_alert(data)
                elif data['risk_level'] == 'HIGH':
                    summary['high'] += 1
        except Exception as e:
            logger.error(f'[ShadowAI] FOFA query error "{query}": {e}')

    # ZoomEye scan
    for query, asset_type in ZOOMEYE_AI_QUERIES:
        try:
            results = zoomeye_search(query)
            for r in results:
                data = {
                    'asset_type':   asset_type,
                    'asset_label':  asset_type.replace('_', ' ').title(),
                    'ip':           r.get('ip', ''),
                    'port':         r.get('port', '80'),
                    'endpoint_url': f'http://{r.get("ip")}:{r.get("port")}',
                    'service_name': r.get('app', asset_type),
                    'auth_required': 1,
                    'model_exposed': 'unknown',
                    'country':      r.get('country', ''),
                    'fofa_query':   query,
                    'http_title':   r.get('title', '')[:200],
                    'response_preview': r.get('banner', '')[:300],
                    'risk_level':   'HIGH',
                    'risk_score':   7.0,
                }
                _upsert_asset(data)
                summary['sources']['zoomeye'] += 1
        except Exception as e:
            logger.error(f'[ShadowAI] ZoomEye error "{query}": {e}')

    logger.info(f'[ShadowAI] Scan done — {summary}')
    return summary


def _fire_alert(data: Dict):
    msg = (
        f'👁 *EXPOSED AI ASSET DETECTED*\n\n'
        f'Service: `{data["asset_label"]}`\n'
        f'IP: `{data["ip"]}:{data["port"]}`\n'
        f'Auth Required: {"✅" if data["auth_required"] else "❌ NONE"}\n'
        f'Models: `{data["model_exposed"]}`\n'
        f'Risk: *{data["risk_level"]}* ({data["risk_score"]}/10)\n'
        f'Country: {data.get("country","unknown")}\n\n'
        f'_VHunt → Shadow AI Discovery_'
    )
    threading.Thread(target=send_alert, args=(msg,), daemon=True).start()


def get_stats() -> Dict:
    conn = get_db()
    try:
        total    = conn.execute('SELECT COUNT(*) FROM shadow_ai_assets').fetchone()[0]
        open_    = conn.execute('SELECT COUNT(*) FROM shadow_ai_assets WHERE auth_required=0').fetchone()[0]
        critical = conn.execute("SELECT COUNT(*) FROM shadow_ai_assets WHERE risk_level='CRITICAL'").fetchone()[0]
        high     = conn.execute("SELECT COUNT(*) FROM shadow_ai_assets WHERE risk_level='HIGH'").fetchone()[0]
        today    = conn.execute("SELECT COUNT(*) FROM shadow_ai_assets WHERE first_seen > date('now')").fetchone()[0]
        by_type  = conn.execute("""
            SELECT asset_type, COUNT(*) as cnt FROM shadow_ai_assets
            GROUP BY asset_type ORDER BY cnt DESC LIMIT 10
        """).fetchall()
        return {
            'total': total, 'open': open_, 'critical': critical,
            'high': high, 'today': today,
            'by_type': [dict(r) for r in by_type]
        }
    finally:
        conn.close()


def get_assets(risk_level: str = None, auth_only: bool = False,
               limit: int = 200) -> List[Dict]:
    conn = get_db()
    try:
        q = 'SELECT * FROM shadow_ai_assets WHERE 1=1'
        params = []
        if risk_level:
            q += ' AND risk_level=?'; params.append(risk_level)
        if auth_only:
            q += ' AND auth_required=0'
        q += ' ORDER BY risk_score DESC, last_checked DESC LIMIT ?'
        params.append(limit)
        return [dict(r) for r in conn.execute(q, params).fetchall()]
    finally:
        conn.close()
