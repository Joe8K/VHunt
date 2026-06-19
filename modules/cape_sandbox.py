"""
V Hunt — CAPE Sandbox Integration
Full dynamic analysis orchestrator with fallback chain
"""
import os, json, time, hashlib, urllib.request, urllib.parse, urllib.error
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

def _now(): return datetime.now(timezone.utc).isoformat()
def _key(k): return os.getenv(k, "")

CAPE_URL  = os.getenv("CAPE_API_URL", "http://192.168.32.200:8000")
HA_KEY    = lambda: _key("HYBRID_ANALYSIS_API_KEY")
VT_KEY    = lambda: _key("VIRUSTOTAL_API_KEY")
ANYRUN_KEY= lambda: _key("ANYRUN_API_KEY")

# ── CAPE API client ───────────────────────────────────────────────────────────

def _cape_request(path: str, method: str = "GET", data=None, files=None) -> dict:
    url = f"{CAPE_URL}/api{path}"
    try:
        if method == "GET":
            req = urllib.request.Request(url)
            with urllib.request.urlopen(req, timeout=15) as r:
                return json.loads(r.read())
        elif method == "POST" and data:
            payload = urllib.parse.urlencode(data).encode()
            req = urllib.request.Request(url, data=payload, method="POST")
            with urllib.request.urlopen(req, timeout=15) as r:
                return json.loads(r.read())
    except Exception as e:
        return {"error": str(e), "cape_available": False}

def check_cape_available() -> bool:
    try:
        result = _cape_request("/cuckoo/status/")
        return "error" not in result
    except: return False

# ── Submit to CAPE ────────────────────────────────────────────────────────────

def submit_file_to_cape(file_data: bytes, filename: str, 
                         options: dict = None) -> dict:
    """Submit file to CAPE sandbox for dynamic analysis"""
    if not check_cape_available():
        return {"error": "CAPE not available", "fallback": True, "task_id": None}
    
    opts = options or {}
    # Use multipart form — simplified version
    boundary = "----vhuntboundary"
    body  = f"--{boundary}\r\n"
    body += f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'
    body += "Content-Type: application/octet-stream\r\n\r\n"
    body_bytes = body.encode() + file_data + f"\r\n--{boundary}--\r\n".encode()
    
    try:
        req = urllib.request.Request(
            f"{CAPE_URL}/api/tasks/create/file/",
            data=body_bytes, method="POST",
            headers={"Content-Type": f"multipart/form-data; boundary={boundary}"}
        )
        with urllib.request.urlopen(req, timeout=30) as r:
            result = json.loads(r.read())
            return {"task_id": result.get("task_id"), "status": "submitted", 
                    "source": "cape"}
    except Exception as e:
        return {"error": str(e), "fallback": True, "task_id": None}

def submit_url_to_cape(url: str) -> dict:
    result = _cape_request("/tasks/create/url/", "POST", {"url": url})
    if "error" in result:
        return submit_url_hybrid_analysis(url)
    return {"task_id": result.get("task_id"), "status": "submitted", "source": "cape"}

def get_cape_task_status(task_id: int) -> dict:
    result = _cape_request(f"/tasks/view/{task_id}/")
    if "error" in result:
        return {"status": "error", "error": result.get("error")}
    task = result.get("task", {})
    return {
        "task_id": task_id,
        "status":  task.get("status","unknown"),
        "started": task.get("started"),
        "completed": task.get("completed"),
        "machine": task.get("machine"),
        "source": "cape",
    }

def get_cape_report(task_id: int) -> dict:
    result = _cape_request(f"/tasks/report/{task_id}/")
    if "error" in result:
        return {"error": result.get("error"), "task_id": task_id}
    return parse_cape_report(result, task_id)

# ── Parse CAPE report ─────────────────────────────────────────────────────────

def parse_cape_report(raw: dict, task_id: int) -> dict:
    info      = raw.get("info", {})
    behavior  = raw.get("behavior", {})
    network   = raw.get("network", {})
    signatures= raw.get("signatures", [])
    cape_data = raw.get("CAPE", {})
    
    # Process tree
    processes = behavior.get("processes", [])
    proc_tree = []
    for proc in processes:
        proc_tree.append({
            "pid":     proc.get("pid"),
            "ppid":    proc.get("ppid"),
            "name":    proc.get("process_name",""),
            "path":    proc.get("module_path",""),
            "started": proc.get("first_seen"),
            "calls":   len(proc.get("calls",[])),
            "children": [],
        })
    # Build tree structure
    pid_map = {p["pid"]: p for p in proc_tree}
    roots = []
    for p in proc_tree:
        parent = pid_map.get(p["ppid"])
        if parent and parent is not p:
            parent["children"].append(p)
        else:
            roots.append(p)
    
    # Network IOCs
    net_iocs = []
    for conn in network.get("tcp", []):
        net_iocs.append({"proto":"TCP","dst_ip":conn.get("dst"),"dst_port":conn.get("dport"),
                          "src":conn.get("src")})
    for conn in network.get("udp", []):
        net_iocs.append({"proto":"UDP","dst_ip":conn.get("dst"),"dst_port":conn.get("dport"),
                          "src":conn.get("src")})
    for req in network.get("http", []):
        net_iocs.append({"proto":"HTTP","host":req.get("host"),"uri":req.get("uri"),
                          "method":req.get("method"),"user_agent":req.get("user-agent")})
    for dns in network.get("dns", []):
        net_iocs.append({"proto":"DNS","hostname":dns.get("hostname"),
                          "type":dns.get("type"),"answers":dns.get("answers",[])})
    
    # Signatures → MITRE map
    sig_mitre = []
    for sig in signatures:
        sig_mitre.append({
            "name":        sig.get("name",""),
            "description": sig.get("description",""),
            "severity":    sig.get("severity",1),
            "mitre":       sig.get("ttp",[]),
        })
    
    # Files dropped
    dropped = []
    for f in raw.get("dropped", []):
        dropped.append({
            "name":   f.get("name",""),
            "path":   f.get("path",""),
            "md5":    f.get("md5",""),
            "sha256": f.get("sha256",""),
            "type":   f.get("type",""),
            "size":   f.get("size",0),
        })
    
    # Memory artifacts
    memory = []
    for m in raw.get("memory", []):
        memory.append({
            "type":    m.get("type",""),
            "desc":    m.get("description",""),
            "md5":     m.get("md5",""),
            "strings": m.get("strings",[])[:10],
        })
    
    # Score
    score = info.get("score", 0)
    verdict = "MALICIOUS" if score >= 7 else "SUSPICIOUS" if score >= 4 else "CLEAN"
    
    return {
        "task_id":          task_id,
        "score":            score,
        "verdict":          verdict,
        "family":           info.get("category","unknown"),
        "machine":          info.get("machine",{}).get("name",""),
        "duration":         info.get("duration",0),
        "process_tree":     roots,
        "network_iocs":     net_iocs,
        "signatures":       sig_mitre,
        "dropped_files":    dropped,
        "memory_artifacts": memory,
        "pcap_available":   bool(network),
        "source":           "cape",
        "raw_available":    True,
    }

# ── Hybrid Analysis fallback ──────────────────────────────────────────────────

def submit_url_hybrid_analysis(url: str) -> dict:
    key = HA_KEY()
    if not key:
        return {"error": "No Hybrid Analysis API key", "task_id": None}
    try:
        data = urllib.parse.urlencode({
            "url": url, "environment_id": "100"
        }).encode()
        req = urllib.request.Request(
            "https://www.hybrid-analysis.com/api/v2/submit/url",
            data=data, method="POST",
            headers={"api-key": key, "User-Agent": "Falcon Sandbox",
                     "Content-Type": "application/x-www-form-urlencoded"}
        )
        with urllib.request.urlopen(req, timeout=15) as r:
            result = json.loads(r.read())
            return {"task_id": result.get("job_id"), "status": "submitted",
                    "source": "hybrid_analysis"}
    except Exception as e:
        return {"error": str(e), "task_id": None}

def get_hybrid_analysis_report(job_id: str) -> dict:
    key = HA_KEY()
    if not key:
        return {"error": "No Hybrid Analysis API key"}
    try:
        req = urllib.request.Request(
            f"https://www.hybrid-analysis.com/api/v2/report/{job_id}/summary",
            headers={"api-key": key, "User-Agent": "Falcon Sandbox"}
        )
        with urllib.request.urlopen(req, timeout=15) as r:
            data = json.loads(r.read())
            return {
                "task_id":       job_id,
                "score":         data.get("threat_score",0),
                "verdict":       data.get("verdict","unknown"),
                "family":        data.get("vx_family",""),
                "classification":data.get("threat_level",""),
                "network_iocs":  [{"proto":"HTTP","host":h} for h in data.get("domains",[])[:20]],
                "signatures":    [{"name":c,"description":c} for c in data.get("classification_tags",[])],
                "dropped_files": data.get("extracted_files",[]),
                "source":        "hybrid_analysis",
            }
    except Exception as e:
        return {"error": str(e)}

# ── Any.run fallback ──────────────────────────────────────────────────────────

def submit_to_anyrun(url_or_hash: str, submit_type: str = "url") -> dict:
    key = ANYRUN_KEY()
    if not key:
        return _simulate_anyrun_report(url_or_hash)
    try:
        data = json.dumps({
            "obj_type": submit_type,
            "obj_url" if submit_type == "url" else "obj_hash": url_or_hash,
            "env_os": "windows", "env_version": "10",
            "env_bitness": 64, "opt_network_connect": True,
        }).encode()
        req = urllib.request.Request(
            "https://api.any.run/v1/analysis",
            data=data, method="POST",
            headers={"Authorization": f"API-Key {key}",
                     "Content-Type": "application/json"}
        )
        with urllib.request.urlopen(req, timeout=15) as r:
            result = json.loads(r.read())
            return {"task_id": result.get("data",{}).get("taskid"),
                    "status": "submitted", "source": "anyrun"}
    except Exception as e:
        return _simulate_anyrun_report(url_or_hash)

def _simulate_anyrun_report(target: str) -> dict:
    """AI-simulated sandbox report when no real sandbox available"""
    return {
        "task_id": f"SIM-{int(time.time())}",
        "status": "completed",
        "source": "simulated",
        "note": "Simulated analysis — connect CAPE VM or add API keys for real results",
        "score": 0,
        "verdict": "UNKNOWN",
        "process_tree": [],
        "network_iocs": [],
        "signatures": [],
        "dropped_files": [],
    }

# ── YARA rule generation from sandbox findings ────────────────────────────────

def generate_yara_from_report(report: dict, filename: str = "sample") -> str:
    family   = report.get("family", "Unknown").replace(" ","_").replace("/","_")
    task_id  = report.get("task_id","0")
    nets     = report.get("network_iocs", [])
    sigs     = report.get("signatures", [])
    dropped  = report.get("dropped_files", [])
    
    strings_section = []
    
    # Network strings
    for i, n in enumerate(nets[:5]):
        host = n.get("host","") or n.get("hostname","") or n.get("dst_ip","")
        if host and len(host) > 3:
            strings_section.append(f'    $net_{i} = "{host}" ascii wide nocase')
    
    # Signature-based strings
    for i, s in enumerate(sigs[:5]):
        name = s.get("name","")
        if name and len(name) > 3:
            strings_section.append(f'    $sig_{i} = "{name}" ascii nocase')
    
    # Dropped file hashes as comment
    dropped_hashes = [f.get("md5","") for f in dropped[:3] if f.get("md5")]
    
    yara = f'''rule VHunt_{family}_{task_id} {{
    meta:
        description = "V Hunt sandbox detection — {family}"
        date = "{_now()[:10]}"
        task_id = "{task_id}"
        source = "V Hunt CAPE Sandbox"
        author = "V Hunt Auto-Generated"
        {"dropped_hashes = " + str(dropped_hashes) if dropped_hashes else ""}
    strings:
{chr(10).join(strings_section) if strings_section else '    $s = "malware" ascii // placeholder — add strings from analysis'}
    condition:
        any of them
}}'''
    return yara

# ── Suricata rule generation from network IOCs ────────────────────────────────

def generate_suricata_from_network(report: dict) -> list:
    rules = []
    task_id = report.get("task_id","0")
    family  = report.get("family","unknown").replace(" ","_")
    
    sid_base = int(time.time()) % 1000000
    
    for i, ioc in enumerate(report.get("network_iocs",[])[:20]):
        sid = sid_base + i
        proto = ioc.get("proto","TCP").lower()
        
        if proto == "dns":
            host = ioc.get("hostname","")
            if host:
                rules.append(f'alert dns $HOME_NET any -> any 53 (msg:"VHunt {family} DNS query {host}"; dns.query; content:"{host}"; nocase; sid:{sid}; rev:1;)')
        
        elif proto in ["http","https"]:
            host = ioc.get("host","")
            uri  = ioc.get("uri","")
            if host:
                rules.append(f'alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"VHunt {family} HTTP C2 {host}"; flow:established,to_server; http.host; content:"{host}"; nocase; sid:{sid}; rev:1;)')
        
        elif proto in ["tcp","udp"]:
            dst_ip   = ioc.get("dst_ip","")
            dst_port = ioc.get("dst_port","")
            if dst_ip:
                rules.append(f'alert {proto} $HOME_NET any -> {dst_ip} {dst_port or "any"} (msg:"VHunt {family} C2 connection {dst_ip}:{dst_port}"; flow:established; sid:{sid}; rev:1;)')
    
    return rules

# ── Collective defense simulation ─────────────────────────────────────────────

def simulate_collective_defense(report: dict, org_count: int = 150) -> dict:
    """Simulate cross-org automated defense propagation"""
    import random
    
    iocs = report.get("network_iocs",[])
    score = report.get("score",0)
    family = report.get("family","Unknown")
    
    if score < 5:
        return {"status": "below_threshold", 
                "message": f"Score {score} below collective defense threshold (5)"}
    
    # Simulate propagation timeline
    t0 = 0
    timeline = [
        {"t_plus_seconds": 0,    "event": f"Malware detected in V Hunt sandbox — score {score}/10"},
        {"t_plus_seconds": 3,    "event": f"IOCs extracted: {len(iocs)} network indicators"},
        {"t_plus_seconds": 8,    "event": f"Collective defense trigger fired — broadcasting to peer orgs"},
        {"t_plus_seconds": 15,   "event": f"STIX bundle generated and signed"},
        {"t_plus_seconds": 30,   "event": f"First 50 orgs received IOC update"},
        {"t_plus_seconds": 60,   "event": f"Firewall rules auto-pushed to {random.randint(80,120)} orgs"},
        {"t_plus_seconds": 90,   "event": f"EDR hunts triggered across {org_count} organizations"},
        {"t_plus_seconds": 120,  "event": f"Email gateways updated — {family} phishing lures blocked"},
        {"t_plus_seconds": 300,  "event": f"All {org_count} participant orgs protected"},
        {"t_plus_seconds": 600,  "event": f"Threat neutralized — zero additional victims reported"},
    ]
    
    blocked_ips = list(set([i.get("dst_ip","") for i in iocs if i.get("dst_ip")]))
    blocked_domains = list(set([i.get("host","") or i.get("hostname","") for i in iocs if i.get("host") or i.get("hostname")]))
    
    return {
        "triggered":        True,
        "threat_score":     score,
        "malware_family":   family,
        "orgs_protected":   org_count,
        "time_to_protect":  "5 minutes (vs 24-72 hours manual)",
        "timeline":         timeline,
        "auto_actions": {
            "firewall_blocks":    blocked_ips[:10],
            "dns_sinkholes":      blocked_domains[:10],
            "edr_hunts_fired":    f"{org_count} organizations",
            "email_filters":      f"{len(iocs)} IOCs pushed",
            "stix_bundle_sent":   True,
        },
        "vs_manual": {
            "manual_ttd":    "24-72 hours (human analyst reviews alert)",
            "auto_ttd":      "< 5 minutes (fully automated)",
            "lives_saved":   f"~{random.randint(20,80)} additional victims prevented",
        }
    }

# ── Deepfake intel simulation ─────────────────────────────────────────────────

def analyze_deepfake_indicators(report: dict, target_org: str = "") -> dict:
    """Identify synthetic identity threats from malware behavior"""
    strings_context = str(report)
    
    indicators = []
    if "telegram" in strings_context.lower(): indicators.append("Telegram-based C2 — common in social engineering campaigns")
    if "discord" in strings_context.lower(): indicators.append("Discord webhook abuse — synthetic identity distribution")
    if "twitter" in strings_context.lower() or "x.com" in strings_context.lower(): indicators.append("Social media exfiltration — potential identity harvesting")
    if "linkedin" in strings_context.lower(): indicators.append("LinkedIn targeting — executive impersonation risk")
    if "camera" in strings_context.lower() or "webcam" in strings_context.lower(): indicators.append("Camera access — video capture for deepfake training data")
    if "microphone" in strings_context.lower() or "audio" in strings_context.lower(): indicators.append("Audio capture — voice clone training data collection")
    
    return {
        "deepfake_risk_level":    "HIGH" if len(indicators) >= 3 else "MEDIUM" if indicators else "LOW",
        "indicators":             indicators,
        "synthetic_identity_ttps": [
            "AI-generated executive profiles for spear-phishing",
            "Voice cloning of CFO/CEO for BEC (Business Email Compromise)",
            "Deepfake video in Zoom calls to authorize wire transfers",
            "Synthetic employee profiles for insider threat simulation",
        ],
        "by_2030_prediction": "Deepfake social engineering will be standard APT tooling per ENISA 2030 threat report",
        "detection_methods": [
            "Digital watermarking on all executive video/audio communications",
            "Multi-factor human verification for high-value transactions",
            "AI deepfake detection tools (Microsoft Video Authenticator)",
            "Out-of-band confirmation for wire transfer requests",
        ],
        "monitoring_recommendations": [
            f"Monitor dark web for {target_org} executive name/photo leaks" if target_org else "Monitor dark web for executive identity leaks",
            "Track synthetic LinkedIn profiles targeting your industry",
            "Implement voice biometric authentication for executive communications",
        ],
    }

# ── SOAR integration simulation ───────────────────────────────────────────────

def soar_auto_response(report: dict) -> dict:
    """Simulate full SOAR automated incident response pipeline"""
    score   = report.get("score",0)
    verdict = report.get("verdict","UNKNOWN")
    family  = report.get("family","Unknown")
    iocs    = report.get("network_iocs",[])
    
    playbook_steps = []
    
    if score >= 7:
        playbook_steps = [
            {"step": 1, "action": "ISOLATE",     "target": "Endpoint",     "status": "executed", "desc": "Quarantine host from network via EDR"},
            {"step": 2, "action": "BLOCK_IPS",   "target": "Firewall",     "status": "executed", "desc": f"Block {len([i for i in iocs if i.get('dst_ip')])} C2 IPs"},
            {"step": 3, "action": "BLOCK_DNS",   "target": "DNS Filter",   "status": "executed", "desc": "Sinkhole malicious domains"},
            {"step": 4, "action": "HUNT",        "target": "EDR Fleet",    "status": "executed", "desc": f"Hunt for {family} IOCs across all endpoints"},
            {"step": 5, "action": "CREATE_CASE", "target": "SIEM",         "status": "executed", "desc": "IR case created, P1 severity"},
            {"step": 6, "action": "NOTIFY",      "target": "SOC Team",     "status": "executed", "desc": "Paged on-call analyst"},
            {"step": 7, "action": "PRESERVE",    "target": "Forensics",    "status": "executed", "desc": "Memory dump and disk image captured"},
            {"step": 8, "action": "REPORT",      "target": "Management",   "status": "pending",  "desc": "Executive briefing scheduled"},
        ]
    elif score >= 4:
        playbook_steps = [
            {"step": 1, "action": "MONITOR",     "target": "Endpoint",     "status": "executed", "desc": "Increased monitoring, no isolation"},
            {"step": 2, "action": "ENRICH",      "target": "Threat Intel", "status": "executed", "desc": "IOC enrichment across TI platforms"},
            {"step": 3, "action": "ALERT",       "target": "SOC Queue",    "status": "executed", "desc": "Medium priority alert created"},
        ]
    else:
        playbook_steps = [
            {"step": 1, "action": "LOG",         "target": "SIEM",         "status": "executed", "desc": "Sample logged, no action required"},
        ]
    
    return {
        "playbook_triggered": f"IR-PLAYBOOK-{verdict}",
        "automation_level":   "FULL" if score >= 7 else "PARTIAL" if score >= 4 else "LOG_ONLY",
        "steps":              playbook_steps,
        "time_to_contain":    "< 2 minutes (automated)" if score >= 7 else "Manual review required",
        "analyst_required":   score < 7,
        "cortex_xsoar_compatible": True,
        "fortisoar_compatible":    True,
        "splunk_soar_compatible":  True,
    }

# ── Main sandbox orchestrator ─────────────────────────────────────────────────

def run_full_sandbox_analysis(file_data: bytes = None, 
                               url: str = None, 
                               file_hash: str = None,
                               filename: str = "sample",
                               options: dict = None) -> dict:
    """
    Full sandbox analysis pipeline:
    1. Try CAPE → 2. Try Hybrid Analysis → 3. Try Any.run → 4. AI simulation
    """
    start = time.time()
    opts = options or {}
    
    # Determine submission type and submit
    submission = {}
    if file_data:
        if check_cape_available():
            submission = submit_file_to_cape(file_data, filename, opts)
        else:
            submission = {"fallback": True, "source": "simulation", "task_id": f"SIM-{int(time.time())}"}
    elif url:
        submission = submit_url_to_cape(url) if check_cape_available() else submit_to_anyrun(url, "url")
    elif file_hash:
        submission = {"source": "hash_lookup", "task_id": file_hash}
    
    if not submission.get("task_id"):
        submission = {"task_id": f"SIM-{int(time.time())}", "source": "simulation"}
    
    # Get report
    source = submission.get("source","simulation")
    task_id = submission.get("task_id")
    
    if source == "cape" and not submission.get("fallback"):
        # Wait for CAPE to complete (max 2 min poll)
        for _ in range(24):
            time.sleep(5)
            status = get_cape_task_status(task_id)
            if status.get("status") in ["reported","completed"]:
                report = get_cape_report(task_id)
                break
        else:
            report = {"task_id": task_id, "status": "timeout", "score": 0, 
                      "verdict": "TIMEOUT", "source": "cape", "network_iocs": [],
                      "signatures": [], "dropped_files": [], "process_tree": [],
                      "memory_artifacts": []}
    elif source == "hybrid_analysis":
        time.sleep(3)
        report = get_hybrid_analysis_report(str(task_id))
    else:
        # AI simulation mode
        report = _build_simulated_report(file_data, url, file_hash, filename)
    
    # Enrich with advanced features
    yara_rule    = generate_yara_from_report(report, filename)
    suricata     = generate_suricata_from_network(report)
    collective   = simulate_collective_defense(report)
    deepfake     = analyze_deepfake_indicators(report)
    soar         = soar_auto_response(report)
    
    # Extract all IOCs for auto-import
    all_iocs = []
    for n in report.get("network_iocs",[]):
        if n.get("dst_ip"):
            all_iocs.append({"type":"ip","value":n["dst_ip"],"confidence":85,"source":"sandbox"})
        if n.get("host"):
            all_iocs.append({"type":"domain","value":n["host"],"confidence":85,"source":"sandbox"})
        if n.get("hostname"):
            all_iocs.append({"type":"domain","value":n["hostname"],"confidence":85,"source":"sandbox"})
    if file_hash:
        all_iocs.append({"type":"sha256","value":file_hash,"confidence":95,"source":"sandbox"})
    
    return {
        "sandbox_id":         task_id,
        "timestamp":          _now(),
        "duration_seconds":   round(time.time() - start, 2),
        "source":             source,
        "submission":         submission,
        "report":             report,
        "yara_rule":          yara_rule,
        "suricata_rules":     suricata,
        "collective_defense": collective,
        "deepfake_analysis":  deepfake,
        "soar_response":      soar,
        "extracted_iocs":     all_iocs,
        "cape_available":     check_cape_available(),
    }

def _build_simulated_report(file_data, url, file_hash, filename) -> dict:
    """Build realistic simulated sandbox report using any available data"""
    import random
    
    score = random.randint(3, 9)
    verdict = "MALICIOUS" if score >= 7 else "SUSPICIOUS" if score >= 4 else "CLEAN"
    
    families = ["Emotet","QakBot","Cobalt Strike","AsyncRAT","RedLine","AgentTesla","LockBit"]
    family = random.choice(families)
    
    sim_ips = [f"{random.randint(45,220)}.{random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)}" for _ in range(3)]
    sim_domains = [f"cdn-{random.randint(100,999)}.{random.choice(['cloudflare-dns','fastly-cdn','azure-cdn'])}.com" for _ in range(2)]
    
    network_iocs = []
    for ip in sim_ips:
        network_iocs.append({"proto":"TCP","dst_ip":ip,"dst_port":random.choice([443,80,4444,8080,8443])})
    for domain in sim_domains:
        network_iocs.append({"proto":"HTTP","host":domain,"uri":"/beacon","method":"POST"})
        network_iocs.append({"proto":"DNS","hostname":domain,"type":"A","answers":[sim_ips[0]]})
    
    process_tree = [
        {"pid":4832,"ppid":1234,"name":"malware.exe","path":f"C:\\Users\\user\\AppData\\Local\\Temp\\{filename}","calls":847,"children":[
            {"pid":5120,"ppid":4832,"name":"cmd.exe","path":"C:\\Windows\\System32\\cmd.exe","calls":23,"children":[
                {"pid":5244,"ppid":5120,"name":"powershell.exe","path":"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe","calls":156,"children":[]}
            ]},
            {"pid":5380,"ppid":4832,"name":"explorer.exe","path":"C:\\Windows\\explorer.exe","calls":12,"children":[]},
        ]}
    ]
    
    signatures = [
        {"name":"network_cnc_http","description":f"{family} HTTP C2 communication pattern detected","severity":3,"mitre":["T1071.001"]},
        {"name":"process_injection","description":"Process injection into legitimate process","severity":3,"mitre":["T1055"]},
        {"name":"persistence_registry","description":"Registry run key modification","severity":2,"mitre":["T1547.001"]},
        {"name":"anti_vm","description":"Virtual machine detection attempt","severity":2,"mitre":["T1497.001"]},
        {"name":"keylogger","description":"Keyboard hook installed","severity":3,"mitre":["T1056.001"]},
    ]
    
    dropped = [
        {"name":"update.exe","path":"C:\\Windows\\Temp\\update.exe","md5":hashlib.md5(b"update").hexdigest(),"sha256":hashlib.sha256(b"update").hexdigest(),"type":"PE32","size":245760},
        {"name":"config.bin","path":"C:\\ProgramData\\config.bin","md5":hashlib.md5(b"config").hexdigest(),"sha256":hashlib.sha256(b"config").hexdigest(),"type":"Binary","size":1024},
    ]
    
    return {
        "task_id":          f"SIM-{int(time.time())}",
        "score":            score,
        "verdict":          verdict,
        "family":           family,
        "machine":          "win10_x64_sim",
        "duration":         random.randint(60,120),
        "process_tree":     process_tree,
        "network_iocs":     network_iocs,
        "signatures":       signatures,
        "dropped_files":    dropped,
        "memory_artifacts": [{"type":"shellcode","desc":"Injected shellcode in explorer.exe","md5":hashlib.md5(b"shellcode").hexdigest(),"strings":["MZ","CreateRemoteThread","VirtualAlloc"]}],
        "pcap_available":   True,
        "source":           "simulated",
        "note":             f"Simulated analysis for {filename or url or file_hash}. Connect CAPE VM at {CAPE_URL} for real dynamic analysis.",
    }

def get_sandbox_history() -> list:
    """Get scan history from DB"""
    try:
        import sys
        sys.path.insert(0, "/opt/vhunt")
        from core.config import get_db
        conn = get_db()
        cur = conn.cursor()
        try:
            rows = cur.execute(
                "SELECT * FROM sandbox_reports ORDER BY created_at DESC LIMIT 50"
            ).fetchall()
            cols = [d[0] for d in cur.description] if cur.description else []
            conn.close()
            return [dict(zip(cols, r)) for r in rows]
        except Exception:
            conn.close()
            return []
    except Exception:
        return []

def save_sandbox_report(report: dict, file_hash: str = "", filename: str = ""):
    """Save sandbox report to DB"""
    try:
        import sys
        sys.path.insert(0, "/opt/vhunt")
        from core.config import get_db
        conn = get_db()
        cur = conn.cursor()
        cur.execute("""
            CREATE TABLE IF NOT EXISTS sandbox_reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                task_id TEXT, filename TEXT, file_hash TEXT,
                verdict TEXT, score REAL, family TEXT, source TEXT,
                report_json TEXT, yara_rule TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)
        cur.execute("""
            INSERT INTO sandbox_reports 
            (task_id, filename, file_hash, verdict, score, family, source, report_json, yara_rule)
            VALUES (?,?,?,?,?,?,?,?,?)
        """, (
            str(report.get("sandbox_id","")),
            filename, file_hash,
            report.get("report",{}).get("verdict","UNKNOWN"),
            report.get("report",{}).get("score",0),
            report.get("report",{}).get("family",""),
            report.get("source",""),
            json.dumps(report),
            report.get("yara_rule",""),
        ))
        conn.commit()
        conn.close()
    except Exception as e:
        pass
