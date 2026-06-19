# ═══════════════════════════════════════════════════════════════════════
# FREE INTEL PROVIDERS — ZoomEye, FOFA, Pulsedive, IntelX, CRT.sh
# ═══════════════════════════════════════════════════════════════════════

@app.route('/api/intel/providers')
@login_required
def api_free_intel_providers():
    """Get status of all free intel providers"""
    try:
        from modules.free_intel import get_providers_status
        return jsonify(get_providers_status())
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/intel/enrich', methods=['POST'])
@login_required
def api_free_intel_enrich():
    """Enrich IOC across all free providers"""
    try:
        from modules.free_intel import enrich_ioc
        data = request.get_json(silent=True) or {}
        value = data.get('value', '').strip()
        ioc_type = data.get('type', 'auto')
        if not value:
            return jsonify({'error': 'value required'}), 400
        result = enrich_ioc(value, ioc_type)
        return jsonify(result)
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/intel/zoomeye', methods=['GET', 'POST'])
@login_required
def api_zoomeye():
    """ZoomEye search"""
    try:
        from modules.free_intel import zoomeye_search, zoomeye_ip
        data = request.get_json(silent=True) or {}
        query = data.get('query') or request.args.get('q', '')
        ip = data.get('ip') or request.args.get('ip', '')
        page = int(request.args.get('page', 1))
        if ip:
            return jsonify(zoomeye_ip(ip))
        if not query:
            return jsonify({'error': 'query or ip required'}), 400
        return jsonify(zoomeye_search(query, page=page))
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/intel/fofa', methods=['GET', 'POST'])
@login_required
def api_fofa():
    """FOFA search"""
    try:
        from modules.free_intel import fofa_search, fofa_ip, fofa_domain
        data = request.get_json(silent=True) or {}
        query = data.get('query') or request.args.get('q', '')
        ip = data.get('ip') or request.args.get('ip', '')
        domain = data.get('domain') or request.args.get('domain', '')
        if ip:
            return jsonify(fofa_ip(ip))
        if domain:
            return jsonify(fofa_domain(domain))
        if not query:
            return jsonify({'error': 'query, ip, or domain required'}), 400
        return jsonify(fofa_search(query))
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/intel/pulsedive', methods=['GET', 'POST'])
@login_required
def api_pulsedive():
    """Pulsedive IOC lookup"""
    try:
        from modules.free_intel import pulsedive_lookup, pulsedive_search, pulsedive_threat
        data = request.get_json(silent=True) or {}
        indicator = data.get('indicator') or request.args.get('q', '')
        threat = data.get('threat') or request.args.get('threat', '')
        search = data.get('search') or request.args.get('search', '')
        if threat:
            from modules.free_intel import pulsedive_threat as pt
            return jsonify(pt(threat))
        if search:
            from modules.free_intel import pulsedive_search as ps
            return jsonify(ps(search))
        if not indicator:
            return jsonify({'error': 'indicator required'}), 400
        return jsonify(pulsedive_lookup(indicator))
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/intel/intelx', methods=['GET', 'POST'])
@login_required
def api_intelx():
    """Intelligence X search"""
    try:
        from modules.free_intel import intelx_search, intelx_email, intelx_domain, intelx_ip
        data = request.get_json(silent=True) or {}
        query = data.get('query') or request.args.get('q', '')
        email = data.get('email') or request.args.get('email', '')
        domain = data.get('domain') or request.args.get('domain', '')
        ip = data.get('ip') or request.args.get('ip', '')
        if email:
            return jsonify(intelx_email(email))
        if domain:
            return jsonify(intelx_domain(domain))
        if ip:
            return jsonify(intelx_ip(ip))
        if not query:
            return jsonify({'error': 'query required'}), 400
        return jsonify(intelx_search(query))
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/intel/crtsh', methods=['GET', 'POST'])
@login_required
def api_crtsh():
    """CRT.sh certificate transparency lookup"""
    try:
        from modules.free_intel import crtsh_subdomains, crtsh_cert
        data = request.get_json(silent=True) or {}
        domain = data.get('domain') or request.args.get('domain', '')
        if not domain:
            return jsonify({'error': 'domain required'}), 400
        return jsonify(crtsh_subdomains(domain))
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/free-intel')
@login_required
def free_intel_page():
    """Free Intel Providers dashboard page"""
    return render_template('free_intel.html')
