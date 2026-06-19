"""
V Hunt — Multi-Sandbox Provider Module
Supports: Hybrid Analysis, Any.run, CAPE (fallback)
Location: /opt/vhunt/modules/sandbox_providers.py
"""
import os
import json
import time
import hashlib
import requests
from datetime import datetime

HYBRID_API_KEY = os.getenv('HYBRID_ANALYSIS_API_KEY', '')
ANYRUN_API_KEY = os.getenv('ANYRUN_API_KEY', '')
CAPE_API_URL   = os.getenv('CAPE_API_URL', 'http://192.168.32.200:8000')

HEADERS_HA = {
    'api-key': HYBRID_API_KEY,
    'User-Agent': 'VHunt-Sandbox/4.0',
    'Accept': 'application/json'
}

# ─────────────────────────────────────────────
# HYBRID ANALYSIS
# ─────────────────────────────────────────────

def ha_submit_file(file_data, filename, env_id=100):
    """Submit file to Hybrid Analysis. env_id: 100=Win7 32bit, 110=Win7 64bit, 120=Win10 64bit"""
    try:
        r = requests.post(
            'https://www.hybrid-analysis.com/api/v2/submit/file',
            headers=HYBRID_API_KEY and {'api-key': HYBRID_API_KEY, 'User-Agent': 'VHunt/4.0'} or {},
            files={'file': (filename, file_data, 'application/octet-stream')},
            data={'environment_id': env_id, 'no_share_third_party': False,
                  'allow_community_access': True},
            timeout=30
        )
        if r.status_code == 200:
            data = r.json()
            return {'success': True, 'job_id': data.get('job_id'), 'sha256': data.get('sha256'),
                    'provider': 'hybrid_analysis'}
        return {'success': False, 'error': r.text}
    except Exception as e:
        return {'success': False, 'error': str(e)}

def ha_submit_url(url, env_id=100):
    """Submit URL to Hybrid Analysis"""
    try:
        r = requests.post(
            'https://www.hybrid-analysis.com/api/v2/submit/url',
            headers={'api-key': HYBRID_API_KEY, 'User-Agent': 'VHunt/4.0'},
            data={'url': url, 'environment_id': env_id},
            timeout=30
        )
        if r.status_code == 200:
            data = r.json()
            return {'success': True, 'job_id': data.get('job_id'), 'sha256': data.get('sha256'),
                    'provider': 'hybrid_analysis'}
        return {'success': False, 'error': r.text}
    except Exception as e:
        return {'success': False, 'error': str(e)}

def ha_lookup_hash(file_hash):
    """Look up existing report by hash"""
    try:
        r = requests.get(
            f'https://www.hybrid-analysis.com/api/v2/search/hash',
            headers={'api-key': HYBRID_API_KEY, 'User-Agent': 'VHunt/4.0'},
            params={'hash': file_hash},
            timeout=20
        )
        if r.status_code == 200:
            results = r.json()
            if results:
                return {'success': True, 'found': True, 'report': results[0], 'provider': 'hybrid_analysis'}
        return {'success': True, 'found': False}
    except Exception as e:
        return {'success': False, 'error': str(e)}

def ha_get_report(job_id, sha256=None):
    """Get full report from Hybrid Analysis"""
    try:
        # Try by job_id first
        if job_id:
            r = requests.get(
                f'https://www.hybrid-analysis.com/api/v2/report/{job_id}/summary',
                headers={'api-key': HYBRID_API_KEY, 'User-Agent': 'VHunt/4.0'},
                timeout=20
            )
            if r.status_code == 200:
                return _parse_ha_report(r.json())

        # Try by sha256
        if sha256:
            r = requests.get(
                f'https://www.hybrid-analysis.com/api/v2/search/hash',
                headers={'api-key': HYBRID_API_KEY, 'User-Agent': 'VHunt/4.0'},
                params={'hash': sha256},
                timeout=20
            )
            if r.status_code == 200:
                results = r.json()
                if results:
                    return _parse_ha_report(results[0])

        return {'status': 'pending', 'provider': 'hybrid_analysis'}
    except Exception as e:
        return {'error': str(e), 'provider': 'hybrid_analysis'}

def _parse_ha_report(data):
    """Parse Hybrid Analysis report into VHunt format"""
    score = data.get('threat_score', 0) or 0
    verdict = 'CLEAN'
    if score >= 70:
        verdict = 'MALICIOUS'
    elif score >= 40:
        verdict = 'SUSPICIOUS'

    # Extract IOCs
    iocs = []
    for ip in (data.get('compromised_hosts') or []):
        iocs.append({'type': 'ip', 'value': ip, 'confidence': 85})
    for domain in (data.get('domains') or []):
        iocs.append({'type': 'domain', 'value': domain, 'confidence': 80})
    for url in (data.get('extracted_urls') or []):
        iocs.append({'type': 'url', 'value': url, 'confidence': 75})

    # Extract MITRE techniques
    mitre = []
    for sig in (data.get('signatures') or []):
        attack_ids = sig.get('attack_id') or []
        if isinstance(attack_ids, str):
            attack_ids = [attack_ids]
        for tid in attack_ids:
            if tid and tid.startswith('T'):
                mitre.append({'technique_id': tid, 'name': sig.get('name', ''), 'severity': sig.get('threat_level_human', 'medium')})

    return {
        'status': 'completed',
        'provider': 'hybrid_analysis',
        'verdict': verdict,
        'score': score,
        'sha256': data.get('sha256', ''),
        'md5': data.get('md5', ''),
        'filename': data.get('submit_name', ''),
        'file_type': data.get('type_short', ''),
        'file_size': data.get('size', 0),
        'analysis_time': data.get('analysis_start_time', ''),
        'environment': data.get('environment_description', ''),
        'extracted_iocs': iocs,
        'mitre_techniques': mitre,
        'network': {
            'hosts': data.get('compromised_hosts', []),
            'domains': data.get('domains', []),
            'urls': data.get('extracted_urls', []),
            'dns': data.get('dns_requests', []),
            'http': data.get('http_requests', []),
        },
        'signatures': [s.get('name') for s in (data.get('signatures') or [])],
        'tags': data.get('tags', []),
        'av_detect': data.get('av_detect', 0),
        'vx_family': data.get('vx_family', ''),
        'report_url': f"https://www.hybrid-analysis.com/sample/{data.get('sha256','')}",
        'raw': data
    }

# ─────────────────────────────────────────────
# ANY.RUN
# ─────────────────────────────────────────────

def anyrun_submit_file(file_data, filename, os_type='windows', bitness=64):
    """Submit file to Any.run"""
    try:
        r = requests.post(
            'https://api.any.run/v1/analysis',
            headers={'Authorization': f'API-Key {ANYRUN_API_KEY}'},
            files={'file': (filename, file_data, 'application/octet-stream')},
            data={'obj_type': 'file', 'env_os': os_type, 'env_bitness': bitness,
                  'opt_network_connect': True, 'opt_privacy_type': 'bylink'},
            timeout=30
        )
        if r.status_code == 200:
            data = r.json()
            task_id = data.get('data', {}).get('taskid', '')
            return {'success': True, 'task_id': task_id, 'provider': 'anyrun'}
        return {'success': False, 'error': r.text}
    except Exception as e:
        return {'success': False, 'error': str(e)}

def anyrun_submit_url(url, os_type='windows', bitness=64):
    """Submit URL to Any.run"""
    try:
        r = requests.post(
            'https://api.any.run/v1/analysis',
            headers={'Authorization': f'API-Key {ANYRUN_API_KEY}',
                     'Content-Type': 'application/json'},
            json={'obj_type': 'url', 'obj_url': url, 'env_os': os_type,
                  'env_bitness': bitness, 'opt_network_connect': True},
            timeout=30
        )
        if r.status_code == 200:
            data = r.json()
            task_id = data.get('data', {}).get('taskid', '')
            return {'success': True, 'task_id': task_id, 'provider': 'anyrun'}
        return {'success': False, 'error': r.text}
    except Exception as e:
        return {'success': False, 'error': str(e)}

def anyrun_get_report(task_id):
    """Get report from Any.run"""
    try:
        r = requests.get(
            f'https://api.any.run/v1/analysis/{task_id}',
            headers={'Authorization': f'API-Key {ANYRUN_API_KEY}'},
            timeout=20
        )
        if r.status_code == 200:
            return _parse_anyrun_report(r.json())
        return {'status': 'pending', 'provider': 'anyrun'}
    except Exception as e:
        return {'error': str(e), 'provider': 'anyrun'}

def _parse_anyrun_report(data):
    """Parse Any.run report into VHunt format"""
    analysis = data.get('data', {}).get('analysis', {})
    content  = data.get('data', {}).get('content', {})
    status   = analysis.get('status', 'running')

    if status != 'done':
        return {'status': 'pending', 'provider': 'anyrun', 'progress': status}

    scores   = analysis.get('scores', {})
    verdict_score = scores.get('verdict', {}).get('score', 0)
    verdict  = 'CLEAN'
    if verdict_score >= 70:
        verdict = 'MALICIOUS'
    elif verdict_score >= 40:
        verdict = 'SUSPICIOUS'

    # IOCs
    iocs = []
    for net in (content.get('network', []) or []):
        if net.get('ip'):
            iocs.append({'type': 'ip', 'value': net['ip'], 'confidence': 85})
        if net.get('domain'):
            iocs.append({'type': 'domain', 'value': net['domain'], 'confidence': 80})

    # MITRE
    mitre = []
    for proc in (content.get('processes', []) or []):
        for t in (proc.get('scores', {}).get('specs', {}).values() or []):
            if isinstance(t, dict) and t.get('value'):
                mitre.append({'technique_id': t.get('value', ''), 'name': t.get('description', '')})

    task_id = analysis.get('permanentUrl', '').split('/')[-1]

    return {
        'status': 'completed',
        'provider': 'anyrun',
        'verdict': verdict,
        'score': verdict_score,
        'sha256': content.get('mainObject', {}).get('hashes', {}).get('sha256', ''),
        'md5':    content.get('mainObject', {}).get('hashes', {}).get('md5', ''),
        'filename': content.get('mainObject', {}).get('filename', ''),
        'file_type': content.get('mainObject', {}).get('type', ''),
        'analysis_time': analysis.get('createdAt', ''),
        'environment': f"{analysis.get('options', {}).get('os', '')} {analysis.get('options', {}).get('bitness', '')}bit",
        'extracted_iocs': iocs,
        'mitre_techniques': mitre,
        'network': {
            'hosts': [n.get('ip') for n in (content.get('network', []) or []) if n.get('ip')],
            'domains': [n.get('domain') for n in (content.get('network', []) or []) if n.get('domain')],
            'dns': content.get('dns', []),
            'http': content.get('http', []),
        },
        'processes': content.get('processes', []),
        'report_url': analysis.get('permanentUrl', ''),
        'raw': data
    }

# ─────────────────────────────────────────────
# UNIFIED SUBMIT — tries all providers
# ─────────────────────────────────────────────

def unified_submit(file_data=None, filename='', url=None, file_hash=None,
                   provider='auto', env='win10'):
    """
    Unified submit across all sandbox providers.
    provider: 'auto' | 'hybrid_analysis' | 'anyrun' | 'cape'
    Returns: {task_id, job_id, sha256, provider, status}
    """
    env_id = 120 if 'win10' in env else 100  # HA env IDs

    if provider == 'hybrid_analysis' or (provider == 'auto' and HYBRID_API_KEY):
        if file_data:
            return ha_submit_file(file_data, filename, env_id)
        elif url:
            return ha_submit_url(url, env_id)
        elif file_hash:
            result = ha_lookup_hash(file_hash)
            if result.get('found'):
                return {'success': True, 'completed': True,
                        'report': result['report'], 'provider': 'hybrid_analysis'}

    if provider == 'anyrun' or (provider == 'auto' and ANYRUN_API_KEY):
        if file_data:
            return anyrun_submit_file(file_data, filename)
        elif url:
            return anyrun_submit_url(url)

    return {'success': False, 'error': 'No sandbox provider configured or submission failed'}

def unified_get_report(task_id=None, job_id=None, sha256=None, provider='auto'):
    """Get report from appropriate provider"""
    if provider == 'hybrid_analysis' or (provider == 'auto' and job_id):
        return ha_get_report(job_id, sha256)
    if provider == 'anyrun' or (provider == 'auto' and task_id and not job_id):
        return anyrun_get_report(task_id)
    return {'status': 'unknown', 'error': 'No provider matched'}

def get_providers_status():
    """Check which providers are configured and available"""
    return {
        'hybrid_analysis': {
            'configured': bool(HYBRID_API_KEY),
            'name': 'Hybrid Analysis',
            'features': ['file', 'url', 'hash', 'behavioral', 'network', 'mitre', 'yara'],
            'free_tier': 'Unlimited public files'
        },
        'anyrun': {
            'configured': bool(ANYRUN_API_KEY),
            'name': 'Any.run',
            'features': ['file', 'url', 'interactive', 'behavioral', 'network', 'mitre'],
            'free_tier': '14 analyses/month'
        },
        'cape': {
            'configured': bool(CAPE_API_URL),
            'api_url': CAPE_API_URL,
            'name': 'CAPE Sandbox',
            'features': ['file', 'unpacking', 'config_extraction', 'yara', 'memory_forensics', 'pcap'],
            'free_tier': 'Self-hosted'
        }
    }
