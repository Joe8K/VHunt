"""
V Hunt — GRC Engine v3.0
Agentic GRC: Risk Management, Compliance, Audit, TPRM, Policies,
Cyber Risk Quantification, CTI Lifecycle, Diamond Model, Kill Chain,
F3EAD, Pyramid of Pain, HUMINT/FININT/GEOINT/SOCMINT
"""
import sqlite3, json, math
from datetime import datetime, timezone, timedelta
from typing import Dict, List, Optional
from modules.ai_provider import call_ai

DB = "/opt/vhunt/data/vhunt.db"

def get_db():
    conn = sqlite3.connect(DB, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn

def _now(): return datetime.now(timezone.utc).isoformat()

# ── Risk Management ───────────────────────────────────────────
def calculate_risk_score(likelihood: int, impact: int) -> dict:
    score = likelihood * impact
    if score >= 20:   level = "CRITICAL"
    elif score >= 12: level = "HIGH"
    elif score >= 6:  level = "MEDIUM"
    else:             level = "LOW"
    return {"score": score, "level": level}

def calculate_ale(asset_value: float, exposure_factor: float, aro: float) -> dict:
    """Annual Loss Expectancy = AV * EF * ARO"""
    sle  = asset_value * exposure_factor
    ale  = sle * aro
    return {"sle": round(sle,2), "ale": round(ale,2),
            "aro": aro, "asset_value": asset_value, "exposure_factor": exposure_factor}

def add_risk(title, description, category, likelihood, impact, owner,
             frameworks=None, financial_impact=0.0):
    rs = calculate_risk_score(likelihood, impact)
    ale_data = calculate_ale(financial_impact, exposure_factor=0.3, aro=0.5)
    conn = get_db(); c = conn.cursor()
    c.execute("""INSERT INTO grc_risks
        (title,description,category,likelihood,impact,risk_score,risk_level,
         owner,frameworks,financial_impact,ale,created_at,updated_at)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (title, description, category, likelihood, impact,
         rs["score"], rs["level"], owner,
         json.dumps(frameworks or []), financial_impact,
         ale_data["ale"], _now(), _now()))
    rid = c.lastrowid
    conn.commit(); conn.close()
    return {"id": rid, **rs, "ale": ale_data["ale"]}

def get_risk_heatmap():
    conn = get_db(); c = conn.cursor()
    risks = c.execute("""SELECT likelihood, impact, risk_level, COUNT(*) as cnt
                         FROM grc_risks GROUP BY likelihood, impact, risk_level""").fetchall()
    conn.close()
    matrix = {}
    for r in risks:
        key = f"{r[0]}x{r[1]}"
        matrix[key] = {"likelihood": r[0], "impact": r[1],
                       "level": r[2], "count": r[3]}
    return {"matrix": matrix, "total": sum(r[3] for r in risks)}

def get_risk_register(status=None, level=None, limit=100):
    conn = get_db(); c = conn.cursor()
    q = "SELECT * FROM grc_risks WHERE 1=1"
    params = []
    if status: q += " AND status=?"; params.append(status)
    if level:  q += " AND risk_level=?"; params.append(level)
    q += " ORDER BY risk_score DESC, created_at DESC LIMIT ?"
    params.append(limit)
    rows = [dict(r) for r in c.execute(q, params).fetchall()]
    conn.close()
    for r in rows:
        try: r["frameworks"] = json.loads(r.get("frameworks","[]"))
        except: r["frameworks"] = []
    return rows

def ai_risk_analysis(risk_id: int) -> dict:
    """AI-powered risk analysis and mitigation recommendations."""
    conn = get_db(); c = conn.cursor()
    risk = c.execute("SELECT * FROM grc_risks WHERE id=?", (risk_id,)).fetchone()
    conn.close()
    if not risk: return {"error": "Risk not found"}
    r = dict(risk)
    prompt = f"""You are a GRC expert. Analyze this risk and provide actionable recommendations.

Risk: {r['title']}
Category: {r['category']}
Description: {r['description']}
Likelihood: {r['likelihood']}/5, Impact: {r['impact']}/5, Score: {r['risk_score']}
Level: {r['risk_level']}
ALE: ${r.get('ale',0):,.0f}
Owner: {r['owner']}

Return JSON:
{{"threat_scenarios":["scenario1","scenario2"],"root_causes":["cause1"],"controls_recommended":[{{"control":"name","framework":"ISO/NIST","priority":"HIGH","effort":"LOW","cost_estimate":"$X"}}],"residual_risk_after_controls":"MEDIUM","roi_calculation":"Reducing from $X ALE to $Y ALE saves $Z","executive_summary":"2 sentences","kris":["KRI 1","KRI 2"]}}"""
    try:
        raw = call_ai(prompt, max_tokens=2000, task="predict")
        import re, json
        m = re.search(r'\{.*\}', raw, re.DOTALL)
        result = json.loads(m.group()) if m else {"raw": raw}
        # Save analysis
        conn2 = get_db(); c2 = conn2.cursor()
        c2.execute("UPDATE grc_risks SET reviewed_at=? WHERE id=?", (_now(), risk_id))
        conn2.commit(); conn2.close()
        return result
    except Exception as e:
        return {"error": str(e)}

# ── Compliance Management ─────────────────────────────────────
def get_compliance_dashboard():
    conn = get_db(); c = conn.cursor()
    frameworks = [dict(r) for r in c.execute("SELECT * FROM grc_frameworks ORDER BY name").fetchall()]
    controls   = c.execute("SELECT status, COUNT(*) FROM grc_controls GROUP BY status").fetchall()
    total_ctrl = c.execute("SELECT COUNT(*) FROM grc_controls").fetchone()[0]
    impl_ctrl  = c.execute("SELECT COUNT(*) FROM grc_controls WHERE status='Implemented'").fetchone()[0]
    conn.close()
    overall_pct = round((impl_ctrl / max(total_ctrl, 1)) * 100, 1)
    return {
        "frameworks":       frameworks,
        "controls_by_status": {r[0]: r[1] for r in controls},
        "total_controls":   total_ctrl,
        "implemented":      impl_ctrl,
        "overall_compliance": overall_pct,
    }

def add_control(control_id, title, description, category, frameworks, owner):
    conn = get_db(); c = conn.cursor()
    c.execute("""INSERT OR IGNORE INTO grc_controls
        (control_id,title,description,category,frameworks,owner,created_at)
        VALUES (?,?,?,?,?,?,?)""",
        (control_id, title, description, category,
         json.dumps(frameworks if isinstance(frameworks,list) else [frameworks]),
         owner, _now()))
    conn.commit(); conn.close()

def cross_walk_control(control_id: str) -> dict:
    """Map a control across all compliance frameworks."""
    mappings = {
        "access_control":    ["ISO 27001:A.9","NIST AC-1","SOC2 CC6.1","PCI 7.1"],
        "encryption":        ["ISO 27001:A.10","NIST SC-28","SOC2 CC6.7","PCI 3.5"],
        "incident_response": ["ISO 27001:A.16","NIST IR-1","SOC2 CC7.4","HIPAA §164.308"],
        "vulnerability_mgmt":["ISO 27001:A.12","NIST SI-2","SOC2 CC7.1","PCI 6.3"],
        "logging_monitoring":["ISO 27001:A.12","NIST AU-2","SOC2 CC7.2","PCI 10.1"],
        "backup_recovery":   ["ISO 27001:A.12","NIST CP-9","SOC2 A1.2","PCI 12.10"],
        "network_security":  ["ISO 27001:A.13","NIST SC-7","SOC2 CC6.6","PCI 1.1"],
        "physical_security": ["ISO 27001:A.11","NIST PE-1","SOC2 CC6.4","PCI 9.1"],
    }
    # Fuzzy match
    cid_lower = control_id.lower()
    for key, maps in mappings.items():
        if key.replace("_","") in cid_lower.replace("_","").replace("-",""):
            return {"control_id": control_id, "mappings": maps,
                    "note": f"Satisfies {len(maps)} framework requirements simultaneously"}
    return {"control_id": control_id, "mappings": [], "note": "No direct mapping found"}

# ── Cyber Risk Quantification ─────────────────────────────────
def quantify_cyber_risk(scenario: str, asset_value: float,
                        threat_frequency: float, vulnerability_pct: float) -> dict:
    """FAIR-inspired cyber risk quantification."""
    # Loss Event Frequency
    lef  = threat_frequency * (vulnerability_pct / 100)
    # Primary Loss
    pl   = asset_value * (vulnerability_pct / 100)
    # Secondary Loss (regulatory, reputational)
    sl   = pl * 0.3
    # Total Loss Exposure
    tle  = pl + sl
    # ALE
    ale  = tle * lef
    # Monte Carlo simulation (simplified)
    import random
    simulations = [
        (asset_value * random.uniform(0.1, 1.0)) *
        (threat_frequency * random.uniform(0.5, 2.0)) *
        (vulnerability_pct / 100 * random.uniform(0.5, 1.5))
        for _ in range(1000)
    ]
    simulations.sort()
    return {
        "scenario":          scenario,
        "asset_value":       asset_value,
        "ale":               round(ale, 2),
        "primary_loss":      round(pl, 2),
        "secondary_loss":    round(sl, 2),
        "total_exposure":    round(tle, 2),
        "loss_event_freq":   round(lef, 3),
        "p10_loss":          round(simulations[100], 2),
        "p50_loss":          round(simulations[500], 2),
        "p90_loss":          round(simulations[900], 2),
        "annualized_loss":   round(sum(simulations)/len(simulations), 2),
        "risk_level":        "CRITICAL" if ale>500000 else "HIGH" if ale>100000 else "MEDIUM" if ale>10000 else "LOW",
        "recommendation":    f"Invest up to ${ale*0.15:,.0f} in controls (15% ALE rule)",
    }

# ── CTI Frameworks ────────────────────────────────────────────
def apply_cti_lifecycle(intel_requirement: str, raw_data: dict) -> dict:
    """Apply 6-phase CTI Lifecycle to intelligence."""
    prompt = f"""You are a CTI analyst. Apply the 6-phase CTI Lifecycle to this intelligence.

Requirement: {intel_requirement}
Raw Data: {json.dumps(raw_data)[:500]}

Return JSON with all 6 phases:
{{"phase1_direction":{{"priority":"HIGH","stakeholders":[],"key_questions":[]}},"phase2_collection":{{"sources":[],"collection_methods":[],"gaps":[]}},"phase3_processing":{{"normalization":"","deduplication":"","enrichment_needed":[]}},"phase4_analysis":{{"key_findings":[],"confidence":"HIGH","tlp":"AMBER","analytical_techniques":[],"judgments":[]}},"phase5_dissemination":{{"format":"STIX","audience":[],"distribution":"","reports_needed":[]}},"phase6_feedback":{{"effectiveness_metrics":[],"gaps_identified":[],"process_improvements":[]}},"overall_assessment":"brief summary"}}"""
    try:
        raw = call_ai(prompt, max_tokens=2000, task="predict")
        import re as _re
        result = {}
        # Try direct parse first
        try:
            result = json.loads(raw)
        except Exception:
            # Find largest JSON object
            m = _re.search(r'\{.*\}', raw, _re.DOTALL)
            if m:
                try:
                    result = json.loads(m.group())
                except Exception:
                    # Fix common AI JSON errors
                    cleaned = m.group()
                    cleaned = _re.sub(r',\s*}', '}', cleaned)
                    cleaned = _re.sub(r',\s*]', ']', cleaned)
                    try:
                        result = json.loads(cleaned)
                    except Exception:
                        result = {"raw": raw[:500], "error": "JSON parse failed"}
        _save_framework_analysis("CTI_Lifecycle", intel_requirement, result)
        return result
    except Exception as e:
        return {"error": str(e)}

def apply_diamond_model(incident: str) -> dict:
    """Apply Diamond Model of Intrusion Analysis."""
    prompt = f"""Apply the Diamond Model of Intrusion Analysis to this incident.

Incident: {incident}

Return JSON:
{{"adversary":{{"name":"","aliases":[],"motivation":"","sophistication":"nation-state|criminal|hacktivist|script-kiddie"}},"infrastructure":{{"type":"","c2_domains":[],"ip_ranges":[],"hosting":""}},"capability":{{"ttps":[],"malware":[],"tools":[],"exploits":[],"novel_techniques":[]}},"victim":{{"industry":"","geography":"","size":"","specific_target":""}},"meta_features":{{"timestamp":"","phase":"","direction":"","methodology":""}},"activity_threads":[],"diamond_confidence":0,"analyst_notes":""}}"""
    try:
        raw = call_ai(prompt, max_tokens=1500, task="predict")
        import re as _re
        result = {}
        try:
            result = json.loads(raw)
        except Exception:
            m = _re.search(r'\{.*\}', raw, _re.DOTALL)
            if m:
                try:
                    result = json.loads(m.group())
                except Exception:
                    cleaned = m.group()
                    cleaned = _re.sub(r',\s*}', '}', cleaned)
                    cleaned = _re.sub(r',\s*]', ']', cleaned)
                    try:
                        result = json.loads(cleaned)
                    except Exception:
                        result = {"raw": raw[:500], "error": "JSON parse failed"}
        _save_framework_analysis("Diamond_Model", incident, result)
        return result
    except Exception as e:
        return {"error": str(e)}

def apply_f3ead(threat_actor: str) -> dict:
    """Apply F3EAD loop (Find-Fix-Finish-Exploit-Analyze-Disseminate)."""
    if not threat_actor or threat_actor.strip() == "":
        return {"error": "threat_actor is required"}
    prompt = f"""Apply the F3EAD intelligence loop to threat actor: {threat_actor}

Return JSON:
{{"find":{{"indicators":[],"hunting_queries":[],"detection_points":[]}},"fix":{{"confirmed_infrastructure":[],"ttps_confirmed":[],"confidence":"HIGH"}},"finish":{{"recommended_actions":[],"priority":"HIGH","timeline":"immediate|24h|72h|30d"}},"exploit":{{"intelligence_value":[],"pivots":[],"new_leads":[]}},"analyze":{{"pattern_of_life":[],"ttps_mapped":[],"mitre_techniques":[],"diamond_nodes":{{}}}},"disseminate":{{"tlp":"AMBER","audience":[],"report_format":"STIX","key_takeaways":[]}},"loop_iteration":1,"effectiveness_score":0}}"""
    try:
        raw = call_ai(prompt, max_tokens=2000, task="predict")
        import re as _re
        result = {}
        # Try direct parse first
        try:
            result = json.loads(raw)
        except Exception:
            # Find largest JSON object
            m = _re.search(r'\{.*\}', raw, _re.DOTALL)
            if m:
                try:
                    result = json.loads(m.group())
                except Exception:
                    # Fix common AI JSON errors
                    cleaned = m.group()
                    cleaned = _re.sub(r',\s*}', '}', cleaned)
                    cleaned = _re.sub(r',\s*]', ']', cleaned)
                    try:
                        result = json.loads(cleaned)
                    except Exception:
                        result = {"raw": raw[:500], "error": "JSON parse failed"}
        _save_framework_analysis("F3EAD", threat_actor, result)
        return result
    except Exception as e:
        return {"error": str(e)}

def apply_pyramid_of_pain(iocs: list, ttps: list) -> dict:
    """Apply Pyramid of Pain to current intelligence."""
    levels = {
        "hash_values":      {"level": 1, "pain": "Trivial", "items": [], "description": "Easiest to change — attacker just recompiles"},
        "ip_addresses":     {"level": 2, "pain": "Easy",    "items": [], "description": "Change proxy/VPN takes minutes"},
        "domain_names":     {"level": 3, "pain": "Simple",  "items": [], "description": "Domain rotation costs time but is easy"},
        "network_artifacts":{"level": 4, "pain": "Annoying","items": [], "description": "User-agents, URIs — requires tool changes"},
        "host_artifacts":   {"level": 5, "pain": "Annoying","items": [], "description": "Registry keys, files — requires retooling"},
        "tools":            {"level": 6, "pain": "Challenging","items":[],"description": "Changing tools is expensive and time-consuming"},
        "ttps":             {"level": 7, "pain": "Tough!",  "items": [], "description": "Behavioral change — hardest to modify"},
    }
    for ioc in iocs:
        t = ioc.get("type","").lower()
        val = ioc.get("value","")
        if t in ("hash","sha256","md5","sha1"): levels["hash_values"]["items"].append(val)
        elif t == "ip":   levels["ip_addresses"]["items"].append(val)
        elif t == "domain": levels["domain_names"]["items"].append(val)
        elif t == "url":  levels["network_artifacts"]["items"].append(val)
    for ttp in ttps:
        levels["ttps"]["items"].append(ttp)
    # Score defender advantage
    ttp_coverage = len(ttps) * 10
    ioc_coverage = len(iocs) * 2
    defender_score = min(ttp_coverage + ioc_coverage, 100)
    return {
        "pyramid": levels,
        "defender_score": defender_score,
        "recommendation": "Focus on TTP-level detection for maximum attacker pain" if defender_score < 50 else "Good TTP coverage — maintain and expand",
        "total_iocs": len(iocs),
        "total_ttps": len(ttps),
    }

def apply_kill_chain(attack_description: str) -> dict:
    """Apply Lockheed Martin Cyber Kill Chain."""
    prompt = f"""Map this attack to the Lockheed Martin Cyber Kill Chain.

Attack: {attack_description}

Return JSON for all 7 phases:
{{"reconnaissance":{{"observed":true,"techniques":[],"indicators":[],"detection_opportunity":""}},"weaponization":{{"observed":false,"techniques":[],"tools":[],"detection_opportunity":""}},"delivery":{{"observed":true,"method":"","indicators":[],"detection_opportunity":""}},"exploitation":{{"observed":true,"cves":[],"techniques":[],"detection_opportunity":""}},"installation":{{"observed":true,"persistence":[],"indicators":[],"detection_opportunity":""}},"c2":{{"observed":true,"protocols":[],"infrastructure":[],"detection_opportunity":""}},"actions_on_objectives":{{"observed":true,"objectives":[],"impact":[],"detection_opportunity":""}},"attack_maturity":"low|medium|high|advanced","defender_actions":[],"campaign_phase":"early|mid|late|post"}}"""
    try:
        raw = call_ai(prompt, max_tokens=2000, task="predict")
        import re as _re
        result = {}
        # Try direct parse first
        try:
            result = json.loads(raw)
        except Exception:
            # Find largest JSON object
            m = _re.search(r'\{.*\}', raw, _re.DOTALL)
            if m:
                try:
                    result = json.loads(m.group())
                except Exception:
                    # Fix common AI JSON errors
                    cleaned = m.group()
                    cleaned = _re.sub(r',\s*}', '}', cleaned)
                    cleaned = _re.sub(r',\s*]', ']', cleaned)
                    try:
                        result = json.loads(cleaned)
                    except Exception:
                        result = {"raw": raw[:500], "error": "JSON parse failed"}
        _save_framework_analysis("Kill_Chain", attack_description, result)
        return result
    except Exception as e:
        return {"error": str(e)}

def apply_unified_kill_chain(threat: str) -> dict:
    """Apply Unified Kill Chain (18 phases, combines ATT&CK + Kill Chain)."""
    phases = [
        "Reconnaissance","Resource Development","Delivery","Social Engineering",
        "Exploitation","Persistence","Defense Evasion","Command & Control",
        "Pivoting","Discovery","Privilege Escalation","Execution",
        "Credential Access","Lateral Movement","Collection","Exfiltration",
        "Impact","Objectives"
    ]
    prompt = f"""Map this threat to the Unified Kill Chain (18 phases).

Threat: {threat}

Return JSON:
{{"phases":[{{"phase":"phase_name","applicable":true,"techniques":[],"mitre_ids":[],"detection":"how to detect","evidence":[]}}],"attacker_goal":"","campaign_type":"espionage|ransomware|sabotage|fraud","sophistication":"nation-state|criminal|hacktivist","recommended_mitigations":[]}}
Include all 18 phases: {', '.join(phases)}"""
    try:
        raw = call_ai(prompt, max_tokens=3000, task="predict")
        import re as _re
        result = {}
        try:
            result = json.loads(raw)
        except Exception:
            m = _re.search(r'\{.*\}', raw, _re.DOTALL)
            if m:
                try:
                    result = json.loads(m.group())
                except Exception:
                    cleaned = m.group()
                    cleaned = _re.sub(r',\s*}', '}', cleaned)
                    cleaned = _re.sub(r',\s*]', ']', cleaned)
                    try:
                        result = json.loads(cleaned)
                    except Exception:
                        result = {"raw": raw[:500], "error": "JSON parse failed"}
        _save_framework_analysis("Unified_Kill_Chain", threat, result)
        return result
    except Exception as e:
        return {"error": str(e)}

# ── Intelligence disciplines ──────────────────────────────────
def humint_collection(target: str, collection_type: str = "dark_web_persona") -> dict:
    """HUMINT collection planning and analysis."""
    prompt = f"""You are a HUMINT (Human Intelligence) specialist in CTI.
Plan a HUMINT collection operation for: {target}
Collection type: {collection_type}

Return JSON:
{{"target_profile":{{"name":"{target}","known_aliases":[],"platforms":[],"languages":[]}},"collection_plan":{{"methods":["dark web persona monitoring","conference OSINT","recruiter intelligence","social engineering (ethical)"],"platforms":[],"timeline":"","legal_considerations":[]}},"source_requirements":[],"elicitation_approach":"","cover_story":"","extraction_indicators":[],"ethics_review":"This is authorized CTI research only","expected_intelligence":[],"risk_assessment":""}}"""
    try:
        raw = call_ai(prompt, max_tokens=1500, task="correlate")
        import re as _re
        try:
            return json.loads(raw)
        except Exception:
            m = _re.search(r'\{.*\}', raw, _re.DOTALL)
            if m:
                try:
                    return json.loads(m.group())
                except Exception:
                    cleaned = _re.sub(r',\s*}', '}', m.group())
                    cleaned = _re.sub(r',\s*]', ']', cleaned)
                    try:
                        return json.loads(cleaned)
                    except Exception:
                        pass
            return {"raw": raw[:300], "error": "JSON parse failed"}
    except Exception as e:
        return {"error": str(e)}

def finint_analysis(entity: str) -> dict:
    """FININT (Financial Intelligence) — blockchain/payment analysis."""
    prompt = f"""You are a Financial Intelligence (FININT) analyst in CTI.
Analyze the financial footprint of: {entity}

Return JSON:
{{"entity":"{entity}","financial_indicators":[],"blockchain_patterns":[],"payment_methods_used":[],"suspected_money_flows":[],"ransomware_wallets":[],"sanctions_exposure":"","financial_risk":"HIGH|MEDIUM|LOW","investigative_leads":[],"tools_recommended":["Chainalysis","TRM Labs","Elliptic"],"open_source_checks":["blockchain.info","etherscan.io","OFAC SDN list"]}}"""
    try:
        raw = call_ai(prompt, max_tokens=1000, task="correlate")
        import re as _re
        try:
            return json.loads(raw)
        except Exception:
            m = _re.search(r'\{.*\}', raw, _re.DOTALL)
            if m:
                try:
                    return json.loads(m.group())
                except Exception:
                    cleaned = _re.sub(r',\s*}', '}', m.group())
                    cleaned = _re.sub(r',\s*]', ']', cleaned)
                    try:
                        return json.loads(cleaned)
                    except Exception:
                        pass
            return {"raw": raw[:300], "error": "JSON parse failed"}
    except Exception as e:
        return {"error": str(e)}

def geoint_analysis(target_org: str, known_infrastructure: list) -> dict:
    """GEOINT (Geospatial Intelligence) — infrastructure mapping."""
    prompt = f"""You are a GEOINT analyst mapping cyber infrastructure.
Target: {target_org}
Known infrastructure: {known_infrastructure[:10]}

Return JSON:
{{"infrastructure_map":[],"hosting_countries":[],"cdn_providers":[],"ip_ranges":[],"asns":[],"physical_locations":[],"geopolitical_assessment":"","jurisdiction_risks":[],"satellite_exposure":"","critical_nodes":[],"interdependencies":[],"shodan_queries":[],"censys_queries":[]}}"""
    try:
        raw = call_ai(prompt, max_tokens=1000, task="correlate")
        import re as _re
        try:
            return json.loads(raw)
        except Exception:
            m = _re.search(r'\{.*\}', raw, _re.DOTALL)
            if m:
                try:
                    return json.loads(m.group())
                except Exception:
                    cleaned = _re.sub(r',\s*}', '}', m.group())
                    cleaned = _re.sub(r',\s*]', ']', cleaned)
                    try:
                        return json.loads(cleaned)
                    except Exception:
                        pass
            return {"raw": raw[:300], "error": "JSON parse failed"}
    except Exception as e:
        return {"error": str(e)}

def socmint_analysis(target: str, platforms: list = None) -> dict:
    """SOCMINT (Social Media Intelligence) analysis."""
    prompt = f"""You are a SOCMINT analyst. Plan social media intelligence collection for: {target}
Platforms: {platforms or ['Twitter/X','LinkedIn','Telegram','Discord','Reddit','GitHub']}

Return JSON:
{{"target":"{target}","platform_presence":[],"key_accounts":[],"language_indicators":[],"posting_patterns":[],"network_connections":[],"recruitment_activity":"","propaganda_campaigns":[],"persona_consistency":"","investigation_queries":[],"monitoring_keywords":[],"notable_associations":[]}}"""
    try:
        raw = call_ai(prompt, max_tokens=1200, task="correlate")
        import re as _re
        try:
            return json.loads(raw)
        except Exception:
            m = _re.search(r'\{.*\}', raw, _re.DOTALL)
            if m:
                try:
                    return json.loads(m.group())
                except Exception:
                    cleaned = _re.sub(r',\s*}', '}', m.group())
                    cleaned = _re.sub(r',\s*]', ']', cleaned)
                    try:
                        return json.loads(cleaned)
                    except Exception:
                        pass
            return {"raw": raw[:300], "error": "JSON parse failed"}
    except Exception as e:
        return {"error": str(e)}

def _save_framework_analysis(framework, input_data, result):
    try:
        import sqlite3, json
        conn = sqlite3.connect(DB, timeout=30)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("""INSERT INTO cti_framework_analyses
            (framework, input_data, result, created_at) VALUES (?,?,?,?)""",
            (framework, str(input_data)[:500], json.dumps(result), _now()))
        conn.commit(); conn.close()
    except Exception: pass

# ── GRC Dashboard Stats ───────────────────────────────────────
def get_grc_dashboard():
    conn = get_db(); c = conn.cursor()
    risks       = c.execute("SELECT risk_level, COUNT(*) FROM grc_risks GROUP BY risk_level").fetchall()
    controls    = c.execute("SELECT status, COUNT(*) FROM grc_controls GROUP BY status").fetchall()
    audits      = c.execute("SELECT status, COUNT(*) FROM grc_audits GROUP BY status").fetchall()
    vendors     = c.execute("SELECT risk_level, COUNT(*) FROM grc_vendors GROUP BY risk_level").fetchall()
    incidents   = c.execute("SELECT severity, COUNT(*) FROM grc_incidents GROUP BY severity").fetchall()
    policies    = c.execute("SELECT status, COUNT(*) FROM grc_policies GROUP BY status").fetchall()
    total_ale   = c.execute("SELECT SUM(ale) FROM grc_risks WHERE status='Open'").fetchone()[0] or 0
    frameworks  = c.execute("SELECT name, compliance_pct FROM grc_frameworks ORDER BY compliance_pct ASC LIMIT 5").fetchall()
    conn.close()
    return {
        "risks_by_level":    {r[0]: r[1] for r in risks},
        "controls_by_status":{r[0]: r[1] for r in controls},
        "audits_by_status":  {r[0]: r[1] for r in audits},
        "vendors_by_risk":   {r[0]: r[1] for r in vendors},
        "incidents_by_sev":  {r[0]: r[1] for r in incidents},
        "policies_by_status":{r[0]: r[1] for r in policies},
        "total_ale":         round(total_ale, 2),
        "weakest_frameworks":[(r[0], r[1]) for r in frameworks],
    }

# ── Vendor TPRM ───────────────────────────────────────────────
def add_vendor(name, category, tier, contact, website, certifications=None):
    conn = get_db(); c = conn.cursor()
    c.execute("""INSERT INTO grc_vendors (name,category,tier,contact,website,certifications,created_at)
        VALUES (?,?,?,?,?,?,?)""",
        (name, category, tier, contact, website,
         json.dumps(certifications or []), _now()))
    vid = c.lastrowid; conn.commit(); conn.close()
    return vid

def assess_vendor_risk(vendor_id: int) -> dict:
    """AI-powered vendor risk assessment."""
    conn = get_db(); c = conn.cursor()
    vendor = c.execute("SELECT * FROM grc_vendors WHERE id=?", (vendor_id,)).fetchone()
    conn.close()
    if not vendor: return {"error": "Vendor not found"}
    v = dict(vendor)
    prompt = f"""You are a TPRM (Third-Party Risk Management) specialist.
Assess this vendor's risk:
Name: {v['name']}, Category: {v['category']}, Tier: {v['tier']}
Certifications: {v.get('certifications','[]')}

Return JSON:
{{"inherent_risk_score":0,"residual_risk_score":0,"risk_level":"HIGH","key_risks":[],"due_diligence_items":[],"questionnaire_sections":["Data Security","Access Controls","Incident Response","Business Continuity","Subprocessors"],"recommended_controls":[],"monitoring_frequency":"annual|semi-annual|quarterly","fourth_party_exposure":"HIGH|MEDIUM|LOW","gdpr_considerations":[],"exit_strategy_required":true}}"""
    try:
        raw = call_ai(prompt, max_tokens=1500, task="correlate")
        import re
        m = re.search(r'\{.*\}', raw, re.DOTALL)
        result = json.loads(m.group()) if m else {}
        # Update vendor risk score
        score = result.get("residual_risk_score", 50)
        level = result.get("risk_level","MEDIUM")
        conn2 = get_db(); c2 = conn2.cursor()
        c2.execute("UPDATE grc_vendors SET risk_score=?,risk_level=?,last_assessed=? WHERE id=?",
                   (score, level, _now(), vendor_id))
        conn2.commit(); conn2.close()
        return result
    except Exception as e:
        return {"error": str(e)}

# ── Audit Management ──────────────────────────────────────────
def create_audit(title, audit_type, framework, auditor, start_date, end_date, scope):
    conn = get_db(); c = conn.cursor()
    c.execute("""INSERT INTO grc_audits (title,audit_type,framework,auditor,start_date,end_date,scope,created_at)
        VALUES (?,?,?,?,?,?,?,?)""",
        (title, audit_type, framework, auditor, start_date, end_date, scope, _now()))
    aid = c.lastrowid; conn.commit(); conn.close()
    return aid

def get_audit_schedule():
    conn = get_db(); c = conn.cursor()
    audits = [dict(r) for r in c.execute(
        "SELECT * FROM grc_audits ORDER BY start_date ASC").fetchall()]
    conn.close()
    return audits

# ── Policy Management ─────────────────────────────────────────
def create_policy(title, category, owner, content, effective_date, review_date):
    conn = get_db(); c = conn.cursor()
    c.execute("""INSERT INTO grc_policies
        (title,category,owner,content,status,effective_date,review_date,created_at,updated_at)
        VALUES (?,?,?,?,'Draft',?,?,?,?)""",
        (title, category, owner, content, effective_date, review_date, _now(), _now()))
    pid = c.lastrowid; conn.commit(); conn.close()
    return pid

def get_policies(status=None):
    conn = get_db(); c = conn.cursor()
    q = "SELECT * FROM grc_policies"
    if status: q += f" WHERE status='{status}'"
    q += " ORDER BY created_at DESC"
    rows = [dict(r) for r in c.execute(q).fetchall()]
    conn.close()
    return rows
