"""
V Hunt — GRC Extended Module v3.1
Bowtie, KRI, Loss Events, ESG, BCM, CCM, Regulatory Scanning,
Agentic AI Remediation, Digital Twin War Gaming, AI TRiSM,
Cyber Insurance, Vendor Portal, FedRAMP, Double Materiality
"""
import sqlite3, json, random, math
from datetime import datetime, timezone, timedelta
from modules.ai_provider import call_ai

DB = "/opt/vhunt/data/vhunt.db"

def get_db():
    conn = sqlite3.connect(DB, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn

def _now(): return datetime.now(timezone.utc).isoformat()
def _extract_json(raw):
    import re
    m = re.search(r'\{.*\}', raw, re.DOTALL)
    try: return json.loads(m.group()) if m else {}
    except: return {}

# ── Bowtie Analysis ────────────────────────────────────────────
def create_bowtie(hazard, top_event, threats, preventive_barriers,
                  recovery_barriers, consequences, escalation_factors="") -> dict:
    conn = get_db(); c = conn.cursor()
    risk = "CRITICAL" if len(consequences) >= 3 else "HIGH" if len(consequences) >= 2 else "MEDIUM"
    c.execute("""INSERT INTO grc_bowtie
        (hazard,top_event,threats,preventive_barriers,recovery_barriers,
         consequences,escalation_factors,risk_level,created_at)
        VALUES (?,?,?,?,?,?,?,?,?)""",
        (hazard, top_event,
         json.dumps(threats if isinstance(threats,list) else [threats]),
         json.dumps(preventive_barriers if isinstance(preventive_barriers,list) else [preventive_barriers]),
         json.dumps(recovery_barriers if isinstance(recovery_barriers,list) else [recovery_barriers]),
         json.dumps(consequences if isinstance(consequences,list) else [consequences]),
         json.dumps(escalation_factors if isinstance(escalation_factors,list) else [escalation_factors]),
         risk, _now()))
    bid = c.lastrowid; conn.commit(); conn.close()
    return {"id": bid, "hazard": hazard, "top_event": top_event, "risk_level": risk}

def get_bowties() -> list:
    conn = get_db(); c = conn.cursor()
    rows = [dict(r) for r in c.execute("SELECT * FROM grc_bowtie ORDER BY created_at DESC").fetchall()]
    conn.close()
    for r in rows:
        for key in ["threats","preventive_barriers","recovery_barriers","consequences","escalation_factors"]:
            try: r[key] = json.loads(r.get(key,"[]"))
            except: r[key] = []
    return rows

def ai_generate_bowtie(scenario: str) -> dict:
    prompt = f"""Generate a complete Bowtie Analysis for this risk scenario: {scenario}

Return JSON:
{{"hazard":"source of risk","top_event":"the central unwanted event","threats":["threat1","threat2","threat3"],"preventive_barriers":["control1","control2","control3"],"recovery_barriers":["mitigation1","mitigation2"],"consequences":["consequence1","consequence2","consequence3"],"escalation_factors":["factor that could worsen situation"],"risk_level":"CRITICAL|HIGH|MEDIUM"}}"""
    try:
        raw = call_ai(prompt, max_tokens=1500, task="predict")
        return _extract_json(raw)
    except Exception as e:
        return {"error": str(e)}

# ── KRI Monitoring ─────────────────────────────────────────────
def get_kris() -> list:
    conn = get_db(); c = conn.cursor()
    rows = [dict(r) for r in c.execute("SELECT * FROM grc_kris ORDER BY name").fetchall()]
    conn.close()
    # Calculate status based on thresholds
    for r in rows:
        val   = r.get("current_value", 0)
        tg    = r.get("threshold_green", 80)
        ta    = r.get("threshold_amber", 60)
        tr    = r.get("threshold_red", 40)
        mtype = r.get("metric_type","percentage")
        # For "hours" metrics: lower is better (inverse logic)
        if mtype == "hours":
            r["status"] = "GREEN" if val <= tg else "AMBER" if val <= ta else "RED"
        else:
            r["status"] = "GREEN" if val >= tg else "AMBER" if val >= ta else "RED"
    return rows

def update_kri(kri_id: int, value: float):
    conn = get_db(); c = conn.cursor()
    c.execute("UPDATE grc_kris SET current_value=?, last_updated=? WHERE id=?",
              (value, _now(), kri_id))
    conn.commit(); conn.close()

def get_kri_dashboard() -> dict:
    kris = get_kris()
    return {
        "kris":        kris,
        "total":       len(kris),
        "green":       sum(1 for k in kris if k["status"]=="GREEN"),
        "amber":       sum(1 for k in kris if k["status"]=="AMBER"),
        "red":         sum(1 for k in kris if k["status"]=="RED"),
        "avg_health":  round(sum(k["current_value"] for k in kris if k.get("metric_type")=="percentage") /
                       max(sum(1 for k in kris if k.get("metric_type")=="percentage"), 1), 1),
    }

# ── Loss Event Tracking ────────────────────────────────────────
def add_loss_event(title, event_type, severity, financial_loss,
                   recovery_cost=0, regulatory_fine=0, root_cause="") -> dict:
    total = financial_loss + recovery_cost + regulatory_fine
    conn  = get_db(); c = conn.cursor()
    c.execute("""INSERT INTO grc_loss_events
        (title,event_type,severity,financial_loss,recovery_cost,regulatory_fine,
         total_impact,root_cause,detected_at,created_at)
        VALUES (?,?,?,?,?,?,?,?,?,?)""",
        (title,event_type,severity,financial_loss,recovery_cost,regulatory_fine,
         total,root_cause,_now(),_now()))
    lid = c.lastrowid; conn.commit(); conn.close()
    return {"id": lid, "total_impact": total}

def get_loss_events() -> list:
    conn = get_db(); c = conn.cursor()
    rows = [dict(r) for r in c.execute("SELECT * FROM grc_loss_events ORDER BY created_at DESC").fetchall()]
    conn.close()
    return rows

def get_loss_summary() -> dict:
    conn = get_db(); c = conn.cursor()
    total_loss = c.execute("SELECT SUM(total_impact) FROM grc_loss_events").fetchone()[0] or 0
    by_type    = c.execute("SELECT event_type, SUM(total_impact), COUNT(*) FROM grc_loss_events GROUP BY event_type").fetchall()
    by_sev     = c.execute("SELECT severity, COUNT(*) FROM grc_loss_events GROUP BY severity").fetchall()
    conn.close()
    return {
        "total_financial_loss": round(total_loss, 2),
        "by_type":  [{"type": r[0], "total": round(r[1] or 0, 2), "count": r[2]} for r in by_type],
        "by_severity": {r[0]: r[1] for r in by_sev},
    }

# ── ESG Module ─────────────────────────────────────────────────
def get_esg_dashboard() -> dict:
    conn = get_db(); c = conn.cursor()
    metrics = [dict(r) for r in c.execute("SELECT * FROM grc_esg_metrics ORDER BY category,metric_name").fetchall()]
    conn.close()
    by_cat = {}
    for m in metrics:
        cat = m["category"]
        by_cat.setdefault(cat, []).append(m)
    # ESG scores
    scores = {}
    for cat, items in by_cat.items():
        achieved = sum(1 for i in items if i["value"] >= i["target"])
        scores[cat] = round((achieved/max(len(items),1))*100, 1)
    return {
        "metrics":     metrics,
        "by_category": by_cat,
        "scores":      scores,
        "overall_esg_score": round(sum(scores.values())/max(len(scores),1), 1),
    }

def double_materiality_assessment(company_context: str) -> dict:
    prompt = f"""Perform a Double Materiality Assessment for: {company_context}

Assess from TWO perspectives:
1. FINANCIAL MATERIALITY: How ESG issues impact the company financially
2. IMPACT MATERIALITY: How the company impacts the environment and society

Return JSON:
{{"financial_material_topics":[{{"topic":"name","impact":"financial impact","severity":"HIGH|MEDIUM|LOW","metrics":[]}}],"impact_material_topics":[{{"topic":"name","impact":"societal/environmental impact","severity":"HIGH|MEDIUM|LOW","sdg_alignment":[]}}],"double_material_topics":["topics material in BOTH dimensions"],"reporting_requirements":["CSRD","ESRS","GRI requirements"],"disclosure_gaps":["what needs to be disclosed but isn't"],"executive_summary":"2 sentences"}}"""
    try:
        raw = call_ai(prompt, max_tokens=2000, task="report")
        return _extract_json(raw)
    except Exception as e:
        return {"error": str(e)}

# ── Business Continuity (BCM) ──────────────────────────────────
def get_bcm_plans() -> list:
    conn = get_db(); c = conn.cursor()
    rows = [dict(r) for r in c.execute("SELECT * FROM grc_bcm_plans ORDER BY criticality DESC").fetchall()]
    conn.close()
    for r in rows:
        try: r["recovery_steps"] = json.loads(r.get("recovery_steps","[]"))
        except: r["recovery_steps"] = []
        try: r["dependencies"] = json.loads(r.get("dependencies","[]"))
        except: r["dependencies"] = []
    return rows

def ai_generate_bcm_plan(service: str, criticality: str = "HIGH") -> dict:
    prompt = f"""Generate a Business Continuity Plan for: {service} (Criticality: {criticality})

Return JSON:
{{"title":"BCM Plan: {service}","service":"{service}","criticality":"{criticality}","rto_hours":4,"rpo_hours":1,"mtpd_hours":72,"recovery_steps":["step1: immediate action","step2: escalation","step3: activate DR","step4: restore","step5: test","step6: return to normal"],"dependencies":["dep1","dep2"],"communication_plan":["who to notify","how","when"],"test_schedule":"quarterly","success_criteria":["criterion1","criterion2"],"stakeholders":["list of key stakeholders"]}}"""
    try:
        raw    = call_ai(prompt, max_tokens=1500, task="report")
        result = _extract_json(raw)
        conn   = get_db(); c = conn.cursor()
        c.execute("""INSERT OR IGNORE INTO grc_bcm_plans
            (title,service,criticality,rto_hours,rpo_hours,mtpd_hours,
             recovery_steps,created_at)
            VALUES (?,?,?,?,?,?,?,?)""",
            (result.get("title",f"BCM: {service}"), service, criticality,
             result.get("rto_hours",4), result.get("rpo_hours",1),
             result.get("mtpd_hours",72),
             json.dumps(result.get("recovery_steps",[])), _now()))
        conn.commit(); conn.close()
        return result
    except Exception as e:
        return {"error": str(e)}

# ── CCM (Continuous Control Monitoring) ───────────────────────
def run_ccm_checks() -> dict:
    """Run automated control checks across the platform."""
    results = []
    conn    = get_db(); c = conn.cursor()

    checks = [
        # (control_id, check_name, check_function)
        ("CC-001", "IOC Feed Freshness",         lambda: _check_ioc_freshness(c)),
        ("CC-002", "Prediction Engine Active",    lambda: _check_predictions_active(c)),
        ("CC-003", "Dark Web Monitor Running",    lambda: _check_darkweb_active(c)),
        ("CC-004", "Database Backup Recent",      lambda: _check_backup_recent()),
        ("CC-005", "High Confidence IOCs Present",lambda: _check_ioc_quality(c)),
        ("CC-006", "Alert Rules Active",          lambda: _check_alert_rules(c)),
        ("CC-007", "Critical CVEs in DB",         lambda: _check_cve_coverage(c)),
        ("CC-008", "Tor Connectivity",            lambda: _check_tor()),
        ("CC-009", "VA Scans Recent",             lambda: _check_va_scans(c)),
        ("CC-010", "GRC Risks Reviewed",          lambda: _check_risk_reviews(c)),
    ]
    passed = failed = 0
    for ctrl_id, ctrl_name, check_fn in checks:
        try:
            status, details, evidence = check_fn()
        except Exception as e:
            status, details, evidence = "FAIL", str(e), ""
        c.execute("""INSERT INTO grc_ccm_results
            (control_id,check_type,status,details,evidence,checked_at)
            VALUES (?,?,?,?,?,?)""",
            (ctrl_id, "automated", status, details, evidence, _now()))
        results.append({"control": ctrl_id, "name": ctrl_name, "status": status, "details": details})
        if status == "PASS": passed += 1
        else: failed += 1
    conn.commit(); conn.close()
    return {
        "total": len(results), "passed": passed, "failed": failed,
        "compliance_score": round((passed/max(len(results),1))*100, 1),
        "results": results, "checked_at": _now()
    }

def _check_ioc_freshness(c):
    count = c.execute("SELECT COUNT(*) FROM iocs WHERE created_at > datetime('now','-24 hours')").fetchone()[0]
    return ("PASS" if count > 10 else "FAIL", f"{count} new IOCs in last 24h", str(count))

def _check_predictions_active(c):
    count = c.execute("SELECT COUNT(*) FROM predictions WHERE generated_at > datetime('now','-6 hours')").fetchone()[0]
    return ("PASS" if count > 0 else "FAIL", f"{count} predictions in last 6h", str(count))

def _check_darkweb_active(c):
    count = c.execute("SELECT COUNT(*) FROM dw_ransomware_victims").fetchone()[0]
    return ("PASS" if count > 1000 else "FAIL", f"{count} dark web victims tracked", str(count))

def _check_backup_recent():
    import os
    backup_dir = "/opt/vhunt/backups"
    if not os.path.exists(backup_dir): return ("FAIL","No backup directory","")
    backups = [f for f in os.listdir(backup_dir) if f.endswith(".db")]
    return ("PASS" if backups else "WARN", f"{len(backups)} backup(s) found", str(len(backups)))

def _check_ioc_quality(c):
    count = c.execute("SELECT COUNT(*) FROM iocs WHERE confidence >= 80").fetchone()[0]
    return ("PASS" if count > 100 else "WARN", f"{count} high-confidence IOCs", str(count))

def _check_alert_rules(c):
    count = c.execute("SELECT COUNT(*) FROM alert_rules WHERE enabled=1").fetchone()[0]
    return ("PASS" if count > 0 else "FAIL", f"{count} active alert rules", str(count))

def _check_cve_coverage(c):
    count = c.execute("SELECT COUNT(*) FROM vulnerabilities WHERE severity='CRITICAL'").fetchone()[0]
    return ("PASS" if count > 50 else "WARN", f"{count} critical CVEs tracked", str(count))

def _check_tor():
    try:
        import requests
        r = requests.get("https://check.torproject.org/api/ip",
                        proxies={"http":"socks5h://127.0.0.1:9050","https":"socks5h://127.0.0.1:9050"},
                        timeout=10)
        is_tor = r.json().get("IsTor", False)
        return ("PASS" if is_tor else "FAIL", "Tor connected" if is_tor else "Tor not connected", str(is_tor))
    except Exception as e:
        return ("WARN", f"Tor check failed: {e}", "")

def _check_va_scans(c):
    count = c.execute("SELECT COUNT(*) FROM va_scans WHERE started_at > datetime('now','-7 days')").fetchone()[0]
    return ("PASS" if count > 0 else "WARN", f"{count} VA scans in last 7 days", str(count))

def _check_risk_reviews(c):
    count = c.execute("SELECT COUNT(*) FROM grc_risks WHERE reviewed_at > datetime('now','-30 days')").fetchone()[0]
    return ("PASS" if count > 0 else "WARN", f"{count} risks reviewed in 30 days", str(count))

def get_ccm_history() -> list:
    conn = get_db(); c = conn.cursor()
    rows = c.execute("""SELECT control_id, status, details, checked_at
                        FROM grc_ccm_results ORDER BY checked_at DESC LIMIT 100""").fetchall()
    conn.close()
    return [dict(r) for r in rows]

# ── Regulatory Horizon Scanning ────────────────────────────────
def scan_regulatory_horizon() -> dict:
    prompt = """You are a regulatory compliance expert. Identify recent and upcoming regulatory changes in 2025-2026 that affect cybersecurity programs.

Return JSON:
{"regulations":[{"name":"DORA","jurisdiction":"EU","effective":"2025-01-17","change_type":"New Requirement","summary":"Digital Operational Resilience Act — financial sector","impact":"HIGH","action":"Map critical systems, test ICT resilience quarterly"},{"name":"NIS2 Directive","jurisdiction":"EU","effective":"2024-10-17","change_type":"Enforcement Active","summary":"Network and Information Security 2 requirements now enforced","impact":"HIGH","action":"Incident reporting within 24h, supply chain risk management"},{"name":"EU AI Act","jurisdiction":"EU","effective":"2025-08-02","change_type":"High-Risk AI Systems","summary":"AI systems used in critical sectors require conformity assessment","impact":"MEDIUM","action":"Inventory all AI systems, classify risk levels"},{"name":"SEC Cybersecurity Rules","jurisdiction":"USA","effective":"2023-12-15","change_type":"Disclosure Required","summary":"Material cybersecurity incidents must be disclosed within 4 days","impact":"HIGH","action":"Establish incident materiality assessment process"},{"name":"PCI DSS v4.0","jurisdiction":"Global","effective":"2025-03-31","change_type":"Mandatory Migration","summary":"PCI DSS v3.2.1 retired, v4.0 mandatory","impact":"HIGH","action":"Complete gap assessment, implement new controls"}],"summary":"5 major regulatory changes require immediate action in 2025-2026"}"""
    try:
        raw    = call_ai(prompt, max_tokens=2000, task="report")
        result = _extract_json(raw)
        # Save to DB
        conn = get_db(); c = conn.cursor()
        for reg in result.get("regulations",[]):
            c.execute("""INSERT OR IGNORE INTO grc_regulatory_alerts
                (regulation,jurisdiction,change_type,summary,impact,effective_date,action_required,created_at)
                VALUES (?,?,?,?,?,?,?,?)""",
                (reg.get("name",""), reg.get("jurisdiction",""), reg.get("change_type",""),
                 reg.get("summary",""), reg.get("impact","MEDIUM"), reg.get("effective",""),
                 reg.get("action",""), _now()))
        conn.commit(); conn.close()
        return result
    except Exception as e:
        return {"error": str(e)}

def get_regulatory_alerts() -> list:
    conn = get_db(); c = conn.cursor()
    rows = [dict(r) for r in c.execute("SELECT * FROM grc_regulatory_alerts ORDER BY impact DESC, effective_date ASC").fetchall()]
    conn.close()
    return rows

# ── Agentic AI Remediation ─────────────────────────────────────
def agentic_remediate(finding_type: str, finding_detail: str, target: str = "") -> dict:
    """AI agent that analyzes a finding and executes remediation steps."""
    prompt = f"""You are an Agentic AI security remediation system. A security finding needs remediation.

Finding Type: {finding_type}
Detail: {finding_detail}
Target: {target}

Generate an automated remediation plan:
Return JSON:
{{"finding":"{finding_type}","severity":"HIGH","automated_fix":true,"fix_commands":["bash command 1","bash command 2"],"ansible_playbook":"- name: Fix\n  hosts: all\n  tasks:\n  - name: Apply fix","verification_command":"command to verify fix worked","estimated_time":"5 minutes","risk_of_fix":"LOW|MEDIUM|HIGH","rollback_command":"command to undo if needed","human_approval_required":false,"confidence_score":85,"explanation":"Why this fix works"}}"""
    try:
        raw    = call_ai(prompt, max_tokens=1500, task="predict")
        result = _extract_json(raw)
        result["agent_timestamp"] = _now()
        result["status"]          = "remediation_plan_generated"
        return result
    except Exception as e:
        return {"error": str(e)}

# ── Digital Twin War Gaming ────────────────────────────────────
def simulate_attack(attack_type: str, target_sector: str = "Finance") -> dict:
    prompt = f"""You are simulating a cyber attack on a digital twin of a {target_sector} organization.
Attack Type: {attack_type}

Simulate the full attack impact:
Return JSON:
{{"attack_type":"{attack_type}","target_sector":"{target_sector}","simulation_id":"sim_001","phases":[{{"phase":"Initial Access","time_to_complete":"2-4 hours","success_probability":0.75,"systems_affected":["email gateway","VPN"],"detection_probability":0.3}},{{"phase":"Lateral Movement","time_to_complete":"24-48 hours","success_probability":0.6,"systems_affected":["AD server","file shares"],"detection_probability":0.45}},{{"phase":"Impact","time_to_complete":"1-2 hours","success_probability":0.8,"systems_affected":["core databases","backup systems"],"detection_probability":0.9}}],"business_impact":{{"revenue_loss_per_hour":125000,"systems_down":["list"],"data_at_risk":"2.5TB","recovery_time_hours":72,"total_financial_impact":12500000}},"rto_breach":true,"rpo_breach":true,"controls_that_failed":["MFA not on VPN","No network segmentation","Backup accessible from network"],"controls_that_worked":["EDR blocked initial payload","DLP alerted on exfiltration attempt"],"recommendations":["Implement network segmentation","Enable MFA on VPN","Isolate backup systems"],"confidence":82}}"""
    try:
        raw = call_ai(prompt, max_tokens=2000, task="predict")
        return _extract_json(raw)
    except Exception as e:
        return {"error": str(e)}

# ── AI TRiSM (AI Trust, Risk, Security Management) ────────────
def get_ai_inventory() -> list:
    conn = get_db(); c = conn.cursor()
    rows = [dict(r) for r in c.execute("SELECT * FROM grc_ai_models ORDER BY risk_level DESC").fetchall()]
    conn.close()
    return rows

def add_ai_model(name, purpose, vendor, data_sources, department) -> dict:
    conn = get_db(); c = conn.cursor()
    c.execute("""INSERT INTO grc_ai_models
        (name,purpose,vendor,data_sources,department,created_at)
        VALUES (?,?,?,?,?,?)""",
        (name, purpose, vendor, json.dumps(data_sources if isinstance(data_sources,list) else [data_sources]),
         department, _now()))
    mid = c.lastrowid; conn.commit(); conn.close()
    return {"id": mid}

def assess_ai_risk(model_id: int) -> dict:
    conn = get_db(); c = conn.cursor()
    model = c.execute("SELECT * FROM grc_ai_models WHERE id=?", (model_id,)).fetchone()
    conn.close()
    if not model: return {"error": "Model not found"}
    m = dict(model)
    prompt = f"""Assess AI risk for this model:
Name: {m['name']}, Purpose: {m['purpose']}, Vendor: {m['vendor']}, Department: {m['department']}

Return JSON:
{{"model":"{m['name']}","risk_level":"HIGH|MEDIUM|LOW","eu_ai_act_category":"prohibited|high-risk|limited-risk|minimal-risk","bias_risks":["risk1"],"security_risks":["risk1"],"privacy_risks":["risk1"],"hallucination_risk":"HIGH|MEDIUM|LOW","recommended_controls":["control1","control2"],"monitoring_required":["what to monitor"],"approval_status":"Pending Review"}}"""
    try:
        raw    = call_ai(prompt, max_tokens=1000, task="correlate")
        result = _extract_json(raw)
        conn2  = get_db(); c2 = conn2.cursor()
        c2.execute("UPDATE grc_ai_models SET risk_level=?, approved=0 WHERE id=?",
                   (result.get("risk_level","MEDIUM"), model_id))
        conn2.commit(); conn2.close()
        return result
    except Exception as e:
        return {"error": str(e)}

# ── Cyber Insurance Optimization ──────────────────────────────
def generate_insurance_report() -> dict:
    conn = get_db(); c = conn.cursor()
    # Gather security posture data
    total_iocs   = c.execute("SELECT COUNT(*) FROM iocs").fetchone()[0]
    total_preds  = c.execute("SELECT COUNT(*) FROM predictions WHERE accuracy_status='confirmed'").fetchone()[0]
    critical_risks = c.execute("SELECT COUNT(*) FROM grc_risks WHERE risk_level IN ('CRITICAL','HIGH')").fetchone()[0]
    va_scans     = c.execute("SELECT COUNT(*) FROM va_scans").fetchone()[0]
    kris         = get_kri_dashboard()
    conn.close()

    prompt = f"""You are a cyber insurance advisor. Generate an insurance optimization report.

Security Posture:
- Active IOC monitoring: {total_iocs:,} IOCs tracked
- Confirmed threat predictions: {total_preds}
- Active VA scans: {va_scans}
- Critical/High risks open: {critical_risks}
- KRI health: {kris.get('avg_health',0)}% average

Return JSON:
{{"executive_summary":"2 sentences","estimated_premium_range":"$X-$Y annually","discount_factors":[{{"control":"24/7 threat monitoring","discount_pct":8,"evidence":"V Hunt CTI platform with {total_iocs} IOCs"}},{{"control":"Regular VA scanning","discount_pct":5,"evidence":"{va_scans} scans conducted"}},{{"control":"Incident response plan","discount_pct":6,"evidence":"BCM plans documented"}}],"coverage_recommendations":[{{"type":"First-party","limit":5000000,"rationale":"Based on ALE calculations"}},{{"type":"Third-party/liability","limit":2000000,"rationale":"Vendor risk exposure"}}],"risk_factors":[{{"factor":"Open critical risks","impact":"Premium increase 15%","mitigation":"Remediate {critical_risks} critical risks"}}],"total_estimated_discount_pct":19,"questions_for_insurer":["Do you cover ransomware without extortion payment?","What is the sub-limit for business interruption?"]}}"""
    try:
        raw = call_ai(prompt, max_tokens=2000, task="report")
        return _extract_json(raw)
    except Exception as e:
        return {"error": str(e)}

# ── SLA Tracking ───────────────────────────────────────────────
def record_sla_event(event_type, event_id, detected_at, responded_at=None, resolved_at=None) -> dict:
    from datetime import datetime
    conn = get_db(); c = conn.cursor()
    det  = datetime.fromisoformat(detected_at)
    ack  = datetime.now(timezone.utc)
    ttd  = int((ack - det).total_seconds() / 60)
    ttr  = 0
    if resolved_at:
        res = datetime.fromisoformat(resolved_at)
        ttr = int((res - det).total_seconds() / 60)
    # SLA thresholds (minutes)
    sla_limits = {"incident": 240, "vulnerability": 10080, "alert": 60}
    sla_limit  = sla_limits.get(event_type, 240)
    sla_breach = 1 if ttr > sla_limit and resolved_at else 0
    c.execute("""INSERT INTO grc_sla_tracking
        (event_type,event_id,detected_at,acknowledged_at,resolved_at,ttr_minutes,ttd_minutes,sla_breach,created_at)
        VALUES (?,?,?,?,?,?,?,?,?)""",
        (event_type, event_id, detected_at, ack.isoformat(),
         resolved_at or "", ttr, ttd, sla_breach, _now()))
    lid = c.lastrowid; conn.commit(); conn.close()
    return {"id": lid, "ttr_minutes": ttr, "ttd_minutes": ttd, "sla_breach": bool(sla_breach)}

def get_sla_dashboard() -> dict:
    conn = get_db(); c = conn.cursor()
    rows = c.execute("SELECT * FROM grc_sla_tracking ORDER BY created_at DESC LIMIT 100").fetchall()
    conn.close()
    events = [dict(r) for r in rows]
    if not events:
        return {"avg_ttr": 0, "avg_ttd": 0, "breach_rate": 0, "total": 0, "events": []}
    avg_ttr    = sum(e["ttr_minutes"] for e in events if e["ttr_minutes"]) / max(len(events),1)
    avg_ttd    = sum(e["ttd_minutes"] for e in events if e["ttd_minutes"]) / max(len(events),1)
    breaches   = sum(1 for e in events if e["sla_breach"])
    return {
        "avg_ttr_minutes":  round(avg_ttr, 0),
        "avg_ttd_minutes":  round(avg_ttd, 0),
        "breach_rate_pct":  round((breaches/max(len(events),1))*100, 1),
        "total":            len(events),
        "breaches":         breaches,
        "events":           events[:20],
    }
