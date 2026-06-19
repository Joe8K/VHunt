"""
V Hunt — BeVigil Mobile App VA Engine v1.0
Full integration: BeVigil API → VA Engine → Mutation Engine → CTI Report
"""
import requests, sqlite3, json, os, re
from datetime import datetime, timezone

DB      = "/opt/vhunt/data/vhunt.db"
TIMEOUT = 20
API_KEY = os.getenv("BEVIGIL_API_KEY", "")
BASE_URL = "https://osint.bevigil.com/api"

def get_db():
    conn = sqlite3.connect(DB, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn

def _now(): return datetime.now(timezone.utc).isoformat()

def scan_app(app_id: str, platform: str = "android") -> dict:
    """
    Full BeVigil scan pipeline:
    1. Check cache
    2. Call BeVigil API
    3. Score findings
    4. AI analysis
    5. Cross-reference with CTI
    6. Generate report
    """
    # Check cache first
    cached = _get_cached_scan(app_id)
    if cached:
        cached["cached"] = True
        return cached

    # Call BeVigil API
    raw_data = _call_bevigil(app_id, platform)
    if raw_data.get("error"):
        return raw_data

    # Parse and score findings
    findings = _parse_findings(raw_data, app_id)

    # AI analysis
    ai_analysis = _ai_analyze(app_id, findings, raw_data)

    # CTI cross-reference
    cti_context = _cti_crossref(app_id, findings)

    # Dark web check
    dw_status = _darkweb_check(app_id)

    # Build full report
    report = {
        "app_id":           app_id,
        "app_name":         raw_data.get("app_name", app_id),
        "platform":         platform,
        "version":          raw_data.get("version", ""),
        "risk_score":       findings["risk_score"],
        "risk_level":       findings["risk_level"],
        "findings":         findings["findings"],
        "summary": {
            "hardcoded_secrets":  findings["hardcoded_secrets"],
            "dangerous_perms":    findings["dangerous_perms"],
            "vulnerable_libs":    findings["vulnerable_libs"],
            "unsafe_endpoints":   findings["unsafe_endpoints"],
            "trackers_found":     findings["trackers_found"],
        },
        "ai_analysis":      ai_analysis,
        "cti_context":      cti_context,
        "dark_web":         dw_status,
        "compliance": {
            "gdpr":    findings["risk_score"] < 50,
            "pci_dss": findings["hardcoded_secrets"] == 0,
            "owasp_mobile": findings["risk_score"] < 60,
        },
        "cached":     False,
        "scanned_at": _now(),
    }

    # Save to DB
    _save_scan(report)

    # Trigger mutation engine for high-risk apps
    if findings["risk_score"] >= 7.0:
        report["mutation_variants"] = _trigger_mutation(app_id, findings)

    return report

def _call_bevigil(package_name: str, platform: str = "android") -> dict:
    """Call BeVigil API — uses real API when key present, simulation only as fallback."""
    import os, requests as _req, time as _t

    # Load env if needed
    api_key = os.environ.get("BEVIGIL_API_KEY", "")
    if not api_key:
        try:
            with open("/opt/vhunt/.env") as _ef:
                for _line in _ef:
                    _line = _line.strip()
                    if _line.startswith("BEVIGIL_API_KEY="):
                        api_key = _line.split("=", 1)[1].strip().strip('"').strip("'")
        except Exception:
            pass

    if not api_key:
        import logging
        logging.getLogger(__name__).warning("BEVIGIL_API_KEY not set — using simulation")
        result = _simulate_bevigil_data(package_name, platform)
        result["_simulated"] = True
        result["_real_api"] = False
        return result

    BASE = "https://osint.bevigil.com/api"
    headers = {"X-Access-Token": api_key}
    out = {
        "_simulated": False,
        "_real_api": True,
        "package_name": package_name,
        "platform": platform,
        "urls": [],
        "subdomains": [],
        "secrets": [],
        "permissions": [],
        "metadata": {}
    }

    # report endpoint — primary data source
    try:
        r = _req.get(f"{BASE}/{package_name}/report/", headers=headers, timeout=30)
        if r.status_code == 200:
            data = r.json()
            report = data.get("report", {})
            results = report.get("results_issues", {})
            metadata = report.get("results_metadata", {})
            scoring = report.get("scoring", {})

            def parse_issue(item):
                info = item.get("issue_info", {})
                matches = item.get("matches", [])
                evidence_parts = []
                for m in matches[:3]:
                    fname = m.get("filename","")
                    for sp in m.get("spans",[])[:1]:
                        preview = sp.get("preview","") or sp.get("value","")
                        if preview: evidence_parts.append(f"{fname}: {preview}")
                return {
                    "type": info.get("id",""),
                    "title": info.get("label",""),
                    "severity": info.get("severity","medium").upper(),
                    "description": info.get("description",""),
                    "impact": info.get("impact",""),
                    "mitigation": info.get("mitigation",""),
                    "cvss": info.get("cvss_score", 0),
                    "cwe": info.get("cwe_id",""),
                    "reference": info.get("reference",""),
                    "evidence": " | ".join(evidence_parts),
                    "file": matches[0].get("filename","") if matches else "",
                    "value": matches[0].get("spans",[{}])[0].get("value","") if matches else "",
                }

            out["secrets"] = [parse_issue(s) for s in results.get("secrets",[]) if isinstance(s,dict)]
            out["vulnerabilities"] = [parse_issue(v) for v in results.get("vuln",[]) if isinstance(v,dict)]
            out["permissions"] = [parse_issue(m) for m in results.get("manifest",[]) if isinstance(m,dict)]
            out["assets"] = results.get("assets",[])
            out["app_name"] = metadata.get("app_name", package_name) if isinstance(metadata,dict) else package_name
            out["version"] = metadata.get("version","") if isinstance(metadata,dict) else ""
            out["risk_score"] = scoring.get("security_score", 0) if isinstance(scoring,dict) else 0
            out["severity_rating"] = report.get("severity_rating", {})
            out["scoring"] = scoring
        elif r.status_code == 404:
            out["_note"] = f"App {package_name} not found in BeVigil database"
        elif r.status_code == 403:
            out["_note"] = "API key invalid or quota exceeded"
    except Exception as ex:
        import logging; logging.getLogger(__name__).error(f"BeVigil report error: {ex}")
    return out

    return out

def _simulate_bevigil_data(app_id: str, platform: str) -> dict:
    """Simulate BeVigil data for demo when no API key is set."""
    import random
    app_parts = app_id.split(".")
    company   = app_parts[1] if len(app_parts) > 1 else app_id

    secrets = [
        {"type": "AWS Access Key", "value": f"AKIA{''.join(random.choices('ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789', k=16))}", "file": "MainActivity.java", "line": random.randint(100,500), "severity": "CRITICAL"},
        {"type": "API Key", "value": f"AIza{''.join(random.choices('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789', k=35))}", "file": "BuildConfig.java", "line": random.randint(20,80), "severity": "HIGH"},
        {"type": "Firebase URL", "value": f"https://{company}-default-rtdb.firebaseio.com", "file": "google-services.json", "line": 15, "severity": "HIGH"},
    ]
    perms = [
        {"permission": "android.permission.READ_CONTACTS", "severity": "HIGH", "reason": "Access to all device contacts"},
        {"permission": "android.permission.RECORD_AUDIO", "severity": "HIGH", "reason": "Microphone access"},
        {"permission": "android.permission.ACCESS_FINE_LOCATION", "severity": "MEDIUM", "reason": "Precise GPS location"},
        {"permission": "android.permission.CAMERA", "severity": "MEDIUM", "reason": "Camera access"},
        {"permission": "android.permission.READ_CALL_LOG", "severity": "HIGH", "reason": "Access to call history"},
    ]
    libs = [
        {"name": "okhttp3", "version": "3.12.0", "cve": "CVE-2023-3635", "cvss": 7.5, "severity": "HIGH"},
        {"name": "jackson-databind", "version": "2.9.8", "cve": "CVE-2019-14379", "cvss": 9.8, "severity": "CRITICAL"},
        {"name": "log4j-core", "version": "2.14.0", "cve": "CVE-2021-44228", "cvss": 10.0, "severity": "CRITICAL"},
    ]
    endpoints = [
        {"url": f"http://api.{company}.com/v1/user", "issue": "Unencrypted HTTP", "severity": "HIGH"},
        {"url": f"https://api.{company}.com/admin/debug", "issue": "Debug endpoint exposed", "severity": "CRITICAL"},
        {"url": f"http://tracking.{company}.com/events", "issue": "Unencrypted tracking", "severity": "MEDIUM"},
    ]
    trackers = ["Firebase Analytics", "Google AdMob", "Facebook Audience Network", "Crashlytics", "AppsFlyer"]

    return {
        "app_id":    app_id,
        "app_name":  f"{company.capitalize()} App",
        "version":   f"{random.randint(1,5)}.{random.randint(0,9)}.{random.randint(0,9)}",
        "platform":  platform,
        "security":  {"hardcoded_secrets": secrets, "vulnerable_libraries": libs, "unsafe_endpoints": endpoints},
        "permissions": {"dangerous": perms},
        "urls":      {"endpoints": endpoints},
        "trackers":  trackers,
        "_simulated": True,
    }

def _parse_findings(raw: dict, app_id: str) -> dict:
    findings = []
    risk_score = float(raw.get("risk_score") or 0)
    secrets_count = 0
    perms_count = 0
    libs_count = 0
    endpoints_count = 0
    trackers_count = 0

    sev_map = {"CRITICAL":9.5,"HIGH":7.5,"MEDIUM":5.0,"LOW":2.0,"INFO":1.0}

    for s in raw.get("secrets", []):
        sev = s.get("severity","HIGH").upper()
        score = sev_map.get(sev, 5.0)
        findings.append({
            "category": "Hardcoded Secret",
            "severity": sev,
            "title": s.get("title", f"Hardcoded {s.get('type','secret')} found"),
            "description": s.get("description",""),
            "evidence": s.get("evidence", s.get("value",""))[:100],
            "file": s.get("file",""),
            "cvss_score": s.get("cvss", score),
            "cwe": s.get("cwe","798"),
            "remediation": s.get("mitigation","Remove hardcoded credentials. Use secure vault."),
            "impact": s.get("impact",""),
        })
        risk_score = max(risk_score, score)
        secrets_count += 1

    for v in raw.get("vulnerabilities", []):
        sev = v.get("severity","MEDIUM").upper()
        score = sev_map.get(sev, 5.0)
        findings.append({
            "category": "Vulnerability",
            "severity": sev,
            "title": v.get("title","Vulnerability"),
            "description": v.get("description",""),
            "evidence": v.get("evidence",""),
            "file": v.get("file",""),
            "cvss_score": v.get("cvss", score),
            "cwe": v.get("cwe",""),
            "remediation": v.get("mitigation","Fix the identified vulnerability."),
            "impact": v.get("impact",""),
        })
        risk_score = max(risk_score, score)

    for p in raw.get("permissions", []):
        sev = p.get("severity","MEDIUM").upper()
        findings.append({
            "category": "Manifest Issue",
            "severity": sev,
            "title": p.get("title","Manifest Issue"),
            "description": p.get("description",""),
            "evidence": p.get("evidence",""),
            "file": p.get("file",""),
            "cvss_score": p.get("cvss", 3.0),
            "cwe": p.get("cwe",""),
            "remediation": p.get("mitigation","Review AndroidManifest.xml settings."),
            "impact": p.get("impact",""),
        })
        perms_count += 1

    level = "CRITICAL" if risk_score >= 9 else "HIGH" if risk_score >= 7 else "MEDIUM" if risk_score >= 4 else "LOW"
    return {
        "findings": findings,
        "risk_score": round(risk_score, 1),
        "risk_level": level,
        "hardcoded_secrets": secrets_count,
        "dangerous_perms": perms_count,
        "vulnerable_libs": libs_count,
        "unsafe_endpoints": endpoints_count,
        "trackers_found": trackers_count,
    }

def _ai_analyze(app_id: str, findings: dict, raw: dict) -> str:
    """AI analysis of mobile app security posture."""
    try:
        from modules.ai_provider import call_ai
        prompt = f"""You are a mobile app security expert. Analyze this app's security posture.

App: {app_id}
Risk Score: {findings['risk_score']}/10
Risk Level: {findings['risk_level']}
Hardcoded Secrets: {findings['hardcoded_secrets']}
Dangerous Permissions: {findings['dangerous_perms']}
Vulnerable Libraries: {findings['vulnerable_libs']}
Unsafe Endpoints: {findings['unsafe_endpoints']}
Trackers: {findings['trackers_found']}

Top Findings:
{chr(10).join(f"- {f['title']} (CVSS:{f['cvss_score']}, {f['severity']})" for f in findings['findings'][:5])}

Provide:
1. Executive summary (2 sentences)
2. Top 3 attack scenarios an adversary could exploit
3. Immediate remediation priorities
4. Compliance implications (GDPR, App Store guidelines)
Keep response under 300 words."""
        return call_ai(prompt, max_tokens=400, task="report")
    except Exception as e:
        return f"AI analysis unavailable: {e}"

def _cti_crossref(app_id: str, findings: dict) -> dict:
    """Cross-reference app findings with CTI database."""
    try:
        conn = get_db(); c = conn.cursor()
        company = app_id.split(".")[1] if "." in app_id else app_id

        # Check if company appears in threat intel
        ioc_hits = c.execute("SELECT COUNT(*) FROM iocs WHERE value LIKE ?",
                             (f"%{company}%",)).fetchone()[0]
        news_hits = c.execute("SELECT title FROM news_feed WHERE title LIKE ? LIMIT 3",
                              (f"%{company}%",)).fetchall()
        actor_hits = c.execute("SELECT name FROM threat_actors WHERE description LIKE ? LIMIT 3",
                               (f"%{company}%",)).fetchall()

        # Check for CVEs from vulnerable libs
        cve_hits = []
        for f in findings["findings"]:
            if "CVE-" in f.get("title",""):
                cve_match = re.findall(r"CVE-\d{4}-\d+", f["title"])
                cve_hits.extend(cve_match)

        conn.close()
        return {
            "ioc_mentions":   ioc_hits,
            "news_mentions":  [r[0] for r in news_hits],
            "threat_actors":  [r[0] for r in actor_hits],
            "cves_found":     cve_hits[:5],
            "threat_level":   "HIGH" if ioc_hits > 0 or len(cve_hits) > 2 else "MEDIUM" if cve_hits else "LOW",
        }
    except Exception as e:
        return {"error": str(e)}

def _darkweb_check(app_id: str) -> dict:
    """Check if app/company appears in dark web data."""
    try:
        conn = get_db(); c = conn.cursor()
        company = app_id.split(".")[1] if "." in app_id else app_id
        victims = c.execute("SELECT group_name, published_at FROM dw_ransomware_victims WHERE victim_name LIKE ? LIMIT 3",
                            (f"%{company}%",)).fetchall()
        conn.close()
        return {
            "found_in_darkweb": len(victims) > 0,
            "ransomware_hits":  [{"group": r[0], "date": r[1]} for r in victims],
            "credential_exposure": "Check HaveIBeenPwned for domain breaches",
        }
    except Exception as e:
        return {"found_in_darkweb": False, "error": str(e)}

def _trigger_mutation(app_id: str, findings: dict) -> list:
    """Trigger mutation engine for high-risk app findings."""
    try:
        from modules.mutation_engine import run_full_mutation
        top_finding = findings["findings"][0] if findings["findings"] else {}
        result = run_full_mutation(
            raw_input  = f"Mobile app {app_id}: {top_finding.get('title','')}",
            seed_type  = "mobile_app",
            num_variants = 3,
        )
        return result.get("variants", [])[:3]
    except Exception:
        return []

def _save_scan(report: dict):
    """Save scan results to database."""
    try:
        conn = get_db(); c = conn.cursor()
        c.execute("""INSERT OR REPLACE INTO bevigil_scans
            (app_id, app_name, platform, version, risk_score, status,
             hardcoded_secrets, dangerous_perms, vulnerable_libs,
             unsafe_endpoints, trackers_found, raw_data, ai_analysis, created_at)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (report["app_id"], report["app_name"], report["platform"],
             report.get("version",""), report["risk_score"],
             "completed", report["summary"]["hardcoded_secrets"],
             report["summary"]["dangerous_perms"], report["summary"]["vulnerable_libs"],
             report["summary"]["unsafe_endpoints"], report["summary"]["trackers_found"],
             json.dumps(report), json.dumps(report.get("ai_analysis","")) if isinstance(report.get("ai_analysis"), dict) else str(report.get("ai_analysis","")), _now()))
        scan_id = c.lastrowid
        # Save individual findings
        for f in report.get("findings", []):
            c.execute("""INSERT INTO bevigil_findings
                (scan_id,category,severity,title,description,evidence,cvss_score,remediation,created_at)
                VALUES (?,?,?,?,?,?,?,?,?)""",
                (scan_id, f["category"], f["severity"], f["title"],
                 f["description"], f["evidence"], f["cvss_score"], f["remediation"], _now()))
        conn.commit(); conn.close()
    except Exception as e:
        print(f"[BeVigil] Save error: {e}")

def _get_cached_scan(app_id: str) -> dict:
    """Get cached scan from database."""
    try:
        conn = get_db(); c = conn.cursor()
        row = c.execute("SELECT * FROM bevigil_scans WHERE app_id=?", (app_id,)).fetchone()
        conn.close()
        if row:
            d = dict(row)
            try: d["raw_data"] = json.loads(d.get("raw_data","{}"))
            except: pass
            return d
        return {}
    except Exception:
        return {}

def get_scan_history() -> list:
    conn = get_db(); c = conn.cursor()
    rows = c.execute("""SELECT app_id, app_name, platform, risk_score, status,
                               hardcoded_secrets, dangerous_perms, vulnerable_libs,
                               unsafe_endpoints, trackers_found, created_at
                        FROM bevigil_scans ORDER BY created_at DESC LIMIT 50""").fetchall()
    conn.close()
    return [dict(r) for r in rows]

def get_scan_detail(app_id: str) -> dict:
    conn = get_db(); c = conn.cursor()
    scan = c.execute("SELECT * FROM bevigil_scans WHERE app_id=?", (app_id,)).fetchone()
    findings = c.execute("SELECT * FROM bevigil_findings WHERE scan_id=(SELECT id FROM bevigil_scans WHERE app_id=?)", (app_id,)).fetchall()
    conn.close()
    if not scan: return {"error": "Scan not found"}
    result = dict(scan)
    result["findings"] = [dict(f) for f in findings]
    try: result["raw_data"] = json.loads(result.get("raw_data","{}"))
    except: pass
    return result
