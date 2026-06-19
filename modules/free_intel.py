"""
V Hunt — Free Alternative Intelligence Providers
ZoomEye · FOFA · Pulsedive · Intelligence X · CRT.sh
Location: /opt/vhunt/modules/free_intel.py
"""
import os
import json
import requests
import base64
from datetime import datetime

ZOOMEYE_KEY  = os.getenv('ZOOMEYE_API_KEY', '')
PULSEDIVE_KEY= os.getenv('PULSEDIVE_API_KEY', '')
INTELX_KEY   = os.getenv('INTELX_API_KEY', '')
FOFA_KEY     = os.getenv('FOFA_API_KEY', '')
FOFA_EMAIL   = os.getenv('FOFA_EMAIL', '')

TIMEOUT = 15

# ─────────────────────────────────────────────
# ZOOMEYE — Internet asset search (Shodan alt)
# ─────────────────────────────────────────────

def zoomeye_search(query, page=1, pagesize=20):
    """Search ZoomEye for internet-connected assets"""
    try:
        r = requests.get(
            'https://api.zoomeye.ai/host/search',
            headers={'API-KEY': ZOOMEYE_KEY},
            params={'query': query, 'page': page, 'pagesize': pagesize},
            timeout=TIMEOUT
        )
        if r.status_code == 200:
            data = r.json()
            results = []
            for m in (data.get('matches') or []):
                results.append({
                    'ip': m.get('ip', ''),
                    'port': m.get('portinfo', {}).get('port', ''),
                    'service': m.get('portinfo', {}).get('service', ''),
                    'banner': m.get('portinfo', {}).get('banner', '')[:200],
                    'country': m.get('geoinfo', {}).get('country', {}).get('names', {}).get('en', ''),
                    'city': m.get('geoinfo', {}).get('city', {}).get('names', {}).get('en', ''),
                    'org': m.get('geoinfo', {}).get('org', ''),
                    'timestamp': m.get('timestamp', ''),
                    'provider': 'zoomeye'
                })
            return {
                'success': True,
                'total': data.get('total', 0),
                'results': results,
                'provider': 'zoomeye'
            }
        return {'success': False, 'error': f'HTTP {r.status_code}: {r.text[:200]}'}
    except Exception as e:
        return {'success': False, 'error': str(e)}

def zoomeye_ip(ip):
    """Get details for specific IP from ZoomEye"""
    try:
        r = requests.get(
            f'https://api.zoomeye.ai/host/search',
            headers={'API-KEY': ZOOMEYE_KEY},
            params={'query': f'ip:{ip}'},
            timeout=TIMEOUT
        )
        if r.status_code == 200:
            data = r.json()
            return {'success': True, 'data': data, 'provider': 'zoomeye'}
        return {'success': False, 'error': r.text[:200]}
    except Exception as e:
        return {'success': False, 'error': str(e)}

# ─────────────────────────────────────────────
# FOFA — Asset search engine (Censys alt)
# ─────────────────────────────────────────────

def fofa_search(query, size=20, page=1, fields='ip,port,host,title,country,server'):
    """Search FOFA for internet assets"""
    try:
        # FOFA requires base64-encoded query
        query_b64 = base64.b64encode(query.encode()).decode()
        r = requests.get(
            'https://fofa.info/api/v1/search/all',
            params={
                'email': FOFA_EMAIL,
                'key': FOFA_KEY,
                'qbase64': query_b64,
                'size': size,
                'page': page,
                'fields': fields
            },
            timeout=TIMEOUT
        )
        if r.status_code == 200:
            data = r.json()
            if data.get('error'):
                return {'success': False, 'error': data.get('errmsg', 'FOFA error')}
            field_list = fields.split(',')
            results = []
            for item in (data.get('results') or []):
                results.append(dict(zip(field_list, item)))
            return {
                'success': True,
                'total': data.get('size', 0),
                'results': results,
                'provider': 'fofa'
            }
        return {'success': False, 'error': f'HTTP {r.status_code}'}
    except Exception as e:
        return {'success': False, 'error': str(e)}

def fofa_ip(ip):
    """Look up specific IP in FOFA"""
    return fofa_search(f'ip="{ip}"', size=10)

def fofa_domain(domain):
    """Look up domain in FOFA"""
    return fofa_search(f'domain="{domain}"', size=10)

# ─────────────────────────────────────────────
# PULSEDIVE — Threat intelligence (GreyNoise alt)
# ─────────────────────────────────────────────

def pulsedive_lookup(indicator, type_hint=None):
    """Look up any IOC in Pulsedive"""
    try:
        params = {'indicator': indicator, 'pretty': 1, 'key': PULSEDIVE_KEY}
        if type_hint:
            params['type'] = type_hint
        r = requests.get(
            'https://pulsedive.com/api/info.php',
            params=params,
            timeout=TIMEOUT
        )
        if r.status_code == 200:
            data = r.json()
            return {
                'success': True,
                'indicator': indicator,
                'risk': data.get('risk', 'unknown'),
                'risk_score': data.get('risk_recommended', 0),
                'type': data.get('type', ''),
                'threats': [t.get('name') for t in (data.get('threats') or [])],
                'feeds': [f.get('name') for f in (data.get('feeds') or [])],
                'attributes': data.get('attributes', {}),
                'seen_active': data.get('seen_active', ''),
                'updated': data.get('stamp_updated', ''),
                'summary': data.get('summary', ''),
                'provider': 'pulsedive',
                'raw': data
            }
        return {'success': False, 'error': f'HTTP {r.status_code}'}
    except Exception as e:
        return {'success': False, 'error': str(e)}

def pulsedive_search(query, limit=20):
    """Search Pulsedive indicators"""
    try:
        r = requests.get(
            'https://pulsedive.com/api/search.php',
            params={'q': query, 'limit': limit, 'pretty': 1, 'key': PULSEDIVE_KEY},
            timeout=TIMEOUT
        )
        if r.status_code == 200:
            data = r.json()
            results = []
            for item in (data.get('results') or []):
                results.append({
                    'indicator': item.get('indicator', ''),
                    'type': item.get('type', ''),
                    'risk': item.get('risk', 'unknown'),
                    'threats': item.get('threats', []),
                    'provider': 'pulsedive'
                })
            return {'success': True, 'results': results, 'provider': 'pulsedive'}
        return {'success': False, 'error': f'HTTP {r.status_code}'}
    except Exception as e:
        return {'success': False, 'error': str(e)}

def pulsedive_threat(threat_name):
    """Get threat profile from Pulsedive"""
    try:
        r = requests.get(
            'https://pulsedive.com/api/info.php',
            params={'threat': threat_name, 'pretty': 1, 'key': PULSEDIVE_KEY},
            timeout=TIMEOUT
        )
        if r.status_code == 200:
            return {'success': True, 'data': r.json(), 'provider': 'pulsedive'}
        return {'success': False, 'error': f'HTTP {r.status_code}'}
    except Exception as e:
        return {'success': False, 'error': str(e)}

# ─────────────────────────────────────────────
# INTELLIGENCE X — Data breach / darknet search
# ─────────────────────────────────────────────

def intelx_search(query, buckets=None, timeout=5, datefrom=None, dateto=None, limit=20):
    """Search Intelligence X for leaked data, pastes, darknet"""
    try:
        # Step 1: Submit search
        payload = {
            'term': query,
            'buckets': buckets or [],
            'timeout': timeout,
            'datefrom': datefrom or '',
            'dateto': dateto or '',
            'sort': 4,  # date desc
            'media': 0,
            'terminate': []
        }
        r = requests.post(
            'https://2.intelx.io/intelligent/search',
            headers={'x-key': INTELX_KEY, 'Content-Type': 'application/json'},
            json=payload,
            timeout=TIMEOUT
        )
        if r.status_code != 200:
            return {'success': False, 'error': f'HTTP {r.status_code}'}

        search_id = r.json().get('id')
        if not search_id:
            return {'success': False, 'error': 'No search ID returned'}

        # Step 2: Get results
        import time
        time.sleep(2)
        r2 = requests.get(
            f'https://2.intelx.io/intelligent/search/result',
            headers={'x-key': INTELX_KEY},
            params={'id': search_id, 'limit': limit, 'offset': 0},
            timeout=TIMEOUT
        )
        if r2.status_code == 200:
            data = r2.json()
            results = []
            for rec in (data.get('records') or []):
                results.append({
                    'name': rec.get('name', ''),
                    'bucket': rec.get('bucket', ''),
                    'date': rec.get('date', ''),
                    'size': rec.get('size', 0),
                    'media': rec.get('media', 0),
                    'storageid': rec.get('storageid', ''),
                    'provider': 'intelx'
                })
            return {
                'success': True,
                'search_id': search_id,
                'total': data.get('found', 0),
                'results': results,
                'provider': 'intelx'
            }
        return {'success': False, 'error': f'Results HTTP {r2.status_code}'}
    except Exception as e:
        return {'success': False, 'error': str(e)}

def intelx_email(email):
    """Search for leaked email in Intelligence X"""
    return intelx_search(email, buckets=['pastes', 'leaks.public'])

def intelx_domain(domain):
    """Search for domain in Intelligence X"""
    return intelx_search(domain, buckets=['pastes', 'leaks.public', 'darknet'])

def intelx_ip(ip):
    """Search for IP in Intelligence X"""
    return intelx_search(ip)

# ─────────────────────────────────────────────
# CRT.SH — Certificate transparency (free, no key)
# ─────────────────────────────────────────────

def crtsh_subdomains(domain):
    """Get subdomains from certificate transparency logs"""
    try:
        r = requests.get(
            'https://crt.sh/',
            params={'q': f'%.{domain}', 'output': 'json'},
            headers={'User-Agent': 'VHunt/4.0'},
            timeout=TIMEOUT
        )
        if r.status_code == 200:
            data = r.json()
            subdomains = set()
            certs = []
            for entry in data:
                names = entry.get('name_value', '').split('\n')
                for name in names:
                    name = name.strip().lstrip('*.')
                    if name and domain in name:
                        subdomains.add(name)
                certs.append({
                    'id': entry.get('id'),
                    'logged_at': entry.get('entry_timestamp', ''),
                    'not_before': entry.get('not_before', ''),
                    'not_after': entry.get('not_after', ''),
                    'issuer': entry.get('issuer_name', ''),
                    'common_name': entry.get('common_name', ''),
                    'names': names
                })
            return {
                'success': True,
                'domain': domain,
                'subdomains': sorted(list(subdomains)),
                'subdomain_count': len(subdomains),
                'certificates': certs[:50],
                'cert_count': len(data),
                'provider': 'crtsh'
            }
        return {'success': False, 'error': f'HTTP {r.status_code}'}
    except Exception as e:
        return {'success': False, 'error': str(e)}

def crtsh_cert(domain, wildcard=True):
    """Get certificate details for domain"""
    query = f'%.{domain}' if wildcard else domain
    try:
        r = requests.get(
            'https://crt.sh/',
            params={'q': query, 'output': 'json'},
            headers={'User-Agent': 'VHunt/4.0'},
            timeout=TIMEOUT
        )
        if r.status_code == 200:
            return {'success': True, 'data': r.json()[:20], 'provider': 'crtsh'}
        return {'success': False, 'error': f'HTTP {r.status_code}'}
    except Exception as e:
        return {'success': False, 'error': str(e)}

# ─────────────────────────────────────────────
# UNIFIED ENRICHMENT — runs all providers on one IOC
# ─────────────────────────────────────────────

def enrich_ioc(value, ioc_type='auto'):
    """
    Enrich an IOC across all free providers.
    ioc_type: 'ip' | 'domain' | 'email' | 'hash' | 'auto'
    """
    results = {'value': value, 'type': ioc_type, 'sources': {}}

    # Auto-detect type
    if ioc_type == 'auto':
        import re
        if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', value):
            ioc_type = 'ip'
        elif '@' in value:
            ioc_type = 'email'
        elif re.match(r'^[a-f0-9]{32,64}$', value, re.I):
            ioc_type = 'hash'
        else:
            ioc_type = 'domain'
        results['type'] = ioc_type

    # Pulsedive — works for all types
    if PULSEDIVE_KEY:
        results['sources']['pulsedive'] = pulsedive_lookup(value)

    if ioc_type == 'ip':
        if ZOOMEYE_KEY:
            results['sources']['zoomeye'] = zoomeye_ip(value)
        if FOFA_KEY and FOFA_EMAIL:
            results['sources']['fofa'] = fofa_ip(value)

    elif ioc_type == 'domain':
        results['sources']['crtsh'] = crtsh_subdomains(value)
        if FOFA_KEY and FOFA_EMAIL:
            results['sources']['fofa'] = fofa_domain(value)
        if INTELX_KEY:
            results['sources']['intelx'] = intelx_domain(value)

    elif ioc_type == 'email':
        if INTELX_KEY:
            results['sources']['intelx'] = intelx_email(value)
        if PULSEDIVE_KEY:
            results['sources']['pulsedive'] = pulsedive_lookup(value)

    return results

def get_providers_status():
    """Check which free intel providers are configured"""
    return {
        'zoomeye':  {'configured': bool(ZOOMEYE_KEY),  'name': 'ZoomEye',        'replaces': 'Shodan',    'free_tier': '10,000 results/month'},
        'fofa':     {'configured': bool(FOFA_KEY and FOFA_EMAIL), 'name': 'FOFA', 'replaces': 'Censys',   'free_tier': '1 query/second'},
        'pulsedive':{'configured': bool(PULSEDIVE_KEY),'name': 'Pulsedive',      'replaces': 'GreyNoise', 'free_tier': 'Unlimited community'},
        'intelx':   {'configured': bool(INTELX_KEY),   'name': 'Intelligence X', 'replaces': 'HIBP',      'free_tier': 'Limited searches'},
        'crtsh':    {'configured': True,                'name': 'CRT.sh',         'replaces': 'Hunter.io', 'free_tier': 'Unlimited (no key needed)'},
    }
