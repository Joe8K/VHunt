"""
V Hunt — Defensive Tools v3.0
Blocklist export, YARA generator, Snort/Suricata rules,
MITRE Navigator export, EDR queries, Velociraptor artifacts
"""
import sqlite3, json, re, os
from datetime import datetime, timezone

DB = "/opt/vhunt/data/vhunt.db"
EXPORT_DIR = "/opt/vhunt/exports"

def get_db():
    conn = sqlite3.connect(DB, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn

def _now(): return datetime.now(timezone.utc).isoformat()
def _ensure_export_dir(): os.makedirs(EXPORT_DIR, exist_ok=True)

# ── Blocklist Export ──────────────────────────────────────────
def export_blocklist(fmt="iptables", ioc_type="ip", min_confidence=70,
                     limit=5000) -> dict:
    _ensure_export_dir()
    conn = get_db(); c = conn.cursor()
    rows = c.execute("""SELECT value, malware_family, confidence FROM iocs
        WHERE type=? AND confidence>=? AND value!=''
        ORDER BY confidence DESC LIMIT ?""",
        (ioc_type, min_confidence, limit)).fetchall()
    conn.close()
    iocs = [dict(r) for r in rows]
    ts   = datetime.now().strftime("%Y%m%d_%H%M%S")
    content = ""
    fname   = ""
    if fmt == "iptables":
        lines = [f"# V Hunt Blocklist — {len(iocs)} IPs — {ts}",
                 "# Apply: iptables-restore < vhunt_blocklist.ipt", ""]
        for ioc in iocs:
            val = ioc["value"].split(":")[0]  # strip port
            if re.match(r'\d+\.\d+\.\d+\.\d+', val):
                lines.append(f"-A INPUT -s {val} -j DROP  # {ioc['malware_family']}")
        lines.extend(["", "COMMIT"])
        content = "\n".join(lines)
        fname   = f"vhunt_blocklist_{ts}.ipt"
    elif fmt == "pfsense":
        lines = [f"# V Hunt pfSense Blocklist — {ts}"]
        for ioc in iocs:
            val = ioc["value"].split(":")[0]
            if re.match(r'\d+\.\d+\.\d+\.\d+', val):
                lines.append(val)
        content = "\n".join(lines)
        fname   = f"vhunt_pfsense_{ts}.txt"
    elif fmt == "cisco_acl":
        lines = [f"! V Hunt Cisco ACL — {ts}"]
        for ioc in iocs:
            val = ioc["value"].split(":")[0]
            if re.match(r'\d+\.\d+\.\d+\.\d+', val):
                lines.append(f"deny ip host {val} any  ! {ioc['malware_family']}")
        lines.append("permit ip any any")
        content = "\n".join(lines)
        fname   = f"vhunt_cisco_acl_{ts}.txt"
    elif fmt == "windows_firewall":
        lines = [f"rem V Hunt Windows Firewall Blocklist — {ts}"]
        for ioc in iocs:
            val = ioc["value"].split(":")[0]
            if re.match(r'\d+\.\d+\.\d+\.\d+', val):
                lines.append(f'netsh advfirewall firewall add rule name="VHunt_{val}" dir=in action=block remoteip={val}')
        content = "\n".join(lines)
        fname   = f"vhunt_windows_fw_{ts}.bat"
    elif fmt == "snort_ip":
        lines = [f"# V Hunt Snort IP Blocklist — {ts}",
                 'var VHUNT_BLACKLIST [']
        ips = [ioc["value"].split(":")[0] for ioc in iocs
               if re.match(r'\d+\.\d+\.\d+\.\d+', ioc["value"].split(":")[0])]
        lines.append(",".join(ips[:500]) + "]")
        lines.append('alert ip $VHUNT_BLACKLIST any -> $HOME_NET any (msg:"V Hunt Blocked IP"; sid:9000001; rev:1;)')
        content = "\n".join(lines)
        fname   = f"vhunt_snort_ips_{ts}.rules"
    elif fmt == "json":
        content = json.dumps({"generated": ts, "count": len(iocs), "iocs": iocs}, indent=2)
        fname   = f"vhunt_blocklist_{ts}.json"
    elif fmt == "stix":
        indicators = []
        for i, ioc in enumerate(iocs[:100]):
            indicators.append({
                "type": "indicator",
                "spec_version": "2.1",
                "id": f"indicator--vhunt-{i:06d}",
                "name": f"{ioc['malware_family']} {ioc_type}",
                "pattern": f"[{ioc_type}:value = '{ioc['value']}']",
                "pattern_type": "stix",
                "valid_from": _now(),
                "confidence": ioc["confidence"],
            })
        bundle = {"type":"bundle","id":f"bundle--vhunt-{ts}",
                  "spec_version":"2.1","objects":indicators}
        content = json.dumps(bundle, indent=2)
        fname   = f"vhunt_stix_{ts}.json"
    # Save file
    fpath = os.path.join(EXPORT_DIR, fname)
    with open(fpath, "w") as f: f.write(content)
    # Log export
    conn2 = get_db(); c2 = conn2.cursor()
    c2.execute("""INSERT INTO blocklist_exports (format,ioc_count,file_path,created_at)
        VALUES (?,?,?,?)""", (fmt, len(iocs), fpath, _now()))
    conn2.commit(); conn2.close()
    return {"format": fmt, "count": len(iocs), "file": fname,
            "path": fpath, "preview": content[:500]}

# ── YARA Rule Generator ───────────────────────────────────────
def generate_yara_rule(malware_family: str, iocs: list = None,
                       strings: list = None) -> dict:
    from modules.ai_provider import call_ai
    # Get IOCs from DB if not provided
    if not iocs:
        conn = get_db(); c = conn.cursor()
        rows = c.execute("""SELECT value, type FROM iocs WHERE malware_family LIKE ?
            AND type IN ('hash','domain','ip') ORDER BY confidence DESC LIMIT 20""",
            (f"%{malware_family}%",)).fetchall()
        conn.close()
        iocs = [{"value": r[0], "type": r[1]} for r in rows]
    hashes  = [i["value"] for i in iocs if i["type"] in ("hash","sha256","md5")]
    domains = [i["value"] for i in iocs if i["type"] == "domain"]
    prompt = f"""Generate a professional YARA rule for malware: {malware_family}

Known IOCs:
Hashes: {hashes[:5]}
Domains: {domains[:5]}
Strings: {strings or []}

Generate a valid YARA rule with:
1. Proper meta section (author, date, description, hash references)
2. Strings section with hex patterns, ASCII strings, wide strings
3. Condition with logical operators

Return ONLY the YARA rule text, nothing else."""
    try:
        rule_text = call_ai(prompt, max_tokens=1500, task="report")
        # Ensure it's a valid YARA structure
        if "rule " not in rule_text:
            rule_text = f"""rule {malware_family.replace(' ','_').replace('-','_')} {{
    meta:
        author = "V Hunt CTI Platform"
        date = "{datetime.now().strftime('%Y-%m-%d')}"
        description = "Detection rule for {malware_family}"
        generated_by = "V Hunt AI"
    strings:
{chr(10).join(f'        $domain{i} = "{d}" ascii' for i,d in enumerate(domains[:3]))}
{chr(10).join(f'        $hash{i} = "{h}" ascii' for i,h in enumerate(hashes[:3]))}
    condition:
        any of them
}}"""
        # Save to DB
        conn = get_db(); c = conn.cursor()
        c.execute("""INSERT INTO yara_rules (name,rule_text,malware_family,created_at)
            VALUES (?,?,?,?)""", (malware_family, rule_text, malware_family, _now()))
        rule_id = c.lastrowid; conn.commit(); conn.close()
        # Save to file
        _ensure_export_dir()
        fname = f"vhunt_{malware_family.replace(' ','_').lower()}_{datetime.now().strftime('%Y%m%d')}.yar"
        fpath = os.path.join(EXPORT_DIR, fname)
        with open(fpath, "w") as f: f.write(rule_text)
        return {"rule_id": rule_id, "name": malware_family,
                "rule": rule_text, "file": fname, "path": fpath}
    except Exception as e:
        return {"error": str(e)}

# ── Snort/Suricata Rule Generator ────────────────────────────
def generate_suricata_rules(iocs: list, threat_name: str = "") -> dict:
    rules = []
    sid   = 9100000
    for ioc in iocs[:50]:
        val  = ioc.get("value","")
        typ  = ioc.get("type","")
        fam  = ioc.get("malware_family","malware")
        if typ == "ip":
            rules.append(f'alert ip {val} any -> $HOME_NET any (msg:"V Hunt {fam} C2 IP"; classtype:trojan-activity; sid:{sid}; rev:1;)')
        elif typ == "domain":
            rules.append(f'alert dns $HOME_NET any -> any 53 (msg:"V Hunt {fam} DNS Query"; dns.query; content:"{val}"; nocase; classtype:trojan-activity; sid:{sid}; rev:1;)')
        elif typ == "url":
            domain = val.split("/")[2] if "/" in val else val
            path   = "/" + "/".join(val.split("/")[3:]) if "/" in val else "/"
            rules.append(f'alert http $HOME_NET any -> any any (msg:"V Hunt {fam} HTTP"; http.host; content:"{domain}"; http.uri; content:"{path[:50]}"; classtype:trojan-activity; sid:{sid}; rev:1;)')
        elif typ in ("hash","sha256","md5"):
            rules.append(f'# Hash {val} — {fam} (use endpoint detection)')
        sid += 1
    _ensure_export_dir()
    ts    = datetime.now().strftime("%Y%m%d_%H%M%S")
    fname = f"vhunt_suricata_{ts}.rules"
    fpath = os.path.join(EXPORT_DIR, fname)
    header = [f"# V Hunt Suricata/Snort Rules — {threat_name}", f"# Generated: {ts}", f"# Rules: {len(rules)}", ""]
    content = "\n".join(header + rules)
    with open(fpath, "w") as f: f.write(content)
    return {"count": len(rules), "file": fname, "path": fpath, "preview": content[:1000]}

# ── MITRE ATT&CK Navigator Export ────────────────────────────
def generate_mitre_navigator_layer(name: str, ttps: list,
                                    description: str = "") -> dict:
    techniques = []
    colors = {"initial-access":"#ff6b35","execution":"#ff4500",
              "persistence":"#e63946","privilege-escalation":"#f4a261",
              "defense-evasion":"#e9c46a","credential-access":"#2a9d8f",
              "discovery":"#264653","lateral-movement":"#457b9d",
              "collection":"#1d3557","exfiltration":"#6d2b3d",
              "command-and-control":"#c9184a","impact":"#7209b7"}
    for ttp in ttps:
        tid = ttp.get("id", ttp) if isinstance(ttp, dict) else ttp
        tac = ttp.get("tactic","") if isinstance(ttp, dict) else ""
        color = colors.get(tac, "#ff4500")
        techniques.append({
            "techniqueID": tid,
            "tactic":      tac,
            "color":       color,
            "comment":     ttp.get("comment","V Hunt detected") if isinstance(ttp,dict) else "V Hunt detected",
            "enabled":     True,
            "score":       ttp.get("score", 75) if isinstance(ttp,dict) else 75,
        })
    layer = {
        "name":           name,
        "versions":       {"attack":"14","navigator":"4.9","layer":"4.5"},
        "domain":         "enterprise-attack",
        "description":    description or f"V Hunt CTI Layer — {name}",
        "filters":        {"platforms":["Windows","Linux","macOS"]},
        "sorting":        3,
        "layout":         {"layout":"side","aggregateFunction":"average","showID":True,"showName":True},
        "hideDisabled":   False,
        "techniques":     techniques,
        "gradient":       {"colors":["#ff6b35","#ff0000"],"minValue":0,"maxValue":100},
        "legendItems":    [{"label":"V Hunt Detected","color":"#ff4500"}],
        "metadata":       [{"name":"generated_by","value":"V Hunt v3.0"},
                           {"name":"date","value":datetime.now().strftime("%Y-%m-%d")}],
    }
    _ensure_export_dir()
    ts    = datetime.now().strftime("%Y%m%d_%H%M%S")
    fname = f"vhunt_mitre_layer_{ts}.json"
    fpath = os.path.join(EXPORT_DIR, fname)
    with open(fpath, "w") as f: json.dump(layer, f, indent=2)
    return {"file": fname, "path": fpath, "techniques": len(techniques),
            "navigator_url": "https://mitre-attack.github.io/attack-navigator/",
            "layer": layer}

# ── EDR Query Export ──────────────────────────────────────────
def generate_edr_queries(iocs: list, platform: str = "crowdstrike") -> dict:
    queries = {"platform": platform, "queries": []}
    ips      = [i["value"] for i in iocs if i.get("type") == "ip"][:20]
    domains  = [i["value"] for i in iocs if i.get("type") == "domain"][:20]
    hashes   = [i["value"] for i in iocs if i.get("type") in ("hash","sha256","md5")][:20]
    if platform == "crowdstrike":
        if ips:
            queries["queries"].append({"name":"Blocked IP Connections","query":
                f'event_simpleName=NetworkConnectIP4 RemoteAddressIP4 IN ({",".join(repr(i) for i in ips)})'})
        if domains:
            queries["queries"].append({"name":"Suspicious DNS Queries","query":
                f'event_simpleName=DnsRequest DomainName IN ({",".join(repr(d) for d in domains)})'})
        if hashes:
            queries["queries"].append({"name":"Known Malware Hash","query":
                f'event_simpleName=ProcessRollup2 SHA256HashData IN ({",".join(repr(h) for h in hashes)})'})
    elif platform == "splunk":
        if ips:
            queries["queries"].append({"name":"Network IOC Hunt","query":
                f'index=network dest_ip IN ({",".join(repr(i) for i in ips)}) | stats count by src_ip,dest_ip,dest_port'})
        if domains:
            queries["queries"].append({"name":"DNS IOC Hunt","query":
                f'index=dns query IN ({",".join(repr(d) for d in domains)}) | stats count by src_ip,query'})
        if hashes:
            queries["queries"].append({"name":"Malware Hash Hunt","query":
                f'index=endpoint hash IN ({",".join(repr(h) for h in hashes)}) | stats count by host,hash,process'})
    elif platform == "sentinel":
        if ips:
            queries["queries"].append({"name":"Network Threat IOC","query":
                f'NetworkCommunicationEvents | where RemoteIP in ({",".join(repr(i) for i in ips)})'})
        if domains:
            queries["queries"].append({"name":"DNS Threat IOC","query":
                f'DnsEvents | where Name in ({",".join(repr(d) for d in domains)})'})
        if hashes:
            queries["queries"].append({"name":"File Hash Hunt","query":
                f'DeviceFileEvents | where SHA256 in ({",".join(repr(h) for h in hashes)})'})
    if platform == "qradar":
        if ips:
            ip_list = " OR ".join([f"sourceip = '{ip}' OR destinationip = '{ip}'" for ip in ips[:10]])
            queries["queries"].append({"name": "Network Connection Hunt", "query": f"SELECT * FROM events WHERE {ip_list} LAST 24 HOURS"})
        if domains:
            dom_list = " OR ".join([f"domainname = '{d}'" for d in domains[:10]])
            queries["queries"].append({"name": "DNS Query Hunt", "query": f"SELECT * FROM events WHERE {dom_list} LAST 24 HOURS"})
        if hashes:
            hash_list = " OR ".join([f"filename = '{h}'" for h in hashes[:10]])
            queries["queries"].append({"name": "File Hash Hunt", "query": f"SELECT * FROM events WHERE {hash_list} LAST 24 HOURS"})
    if platform == "elastic":
        if ips:
            ip_list = " OR ".join([f"destination.ip:{ip}" for ip in ips[:10]])
            queries["queries"].append({"name": "Network Hunt", "query": f"({ip_list})"})
        if domains:
            dom_list = " OR ".join([f"dns.question.name:{d}" for d in domains[:10]])
            queries["queries"].append({"name": "DNS Hunt", "query": f"({dom_list})"})
    return queries

# ── Velociraptor VQL Artifact ─────────────────────────────────
def generate_velociraptor_artifact(hunt_name: str, iocs: list) -> dict:
    domains = [i["value"] for i in iocs if i.get("type") == "domain"][:20]
    ips     = [i["value"] for i in iocs if i.get("type") == "ip"][:20]
    hashes  = [i["value"] for i in iocs if i.get("type") in ("hash","sha256","md5")][:20]
    artifact = f"""name: VHunt.Hunt.{hunt_name.replace(' ','.')}
description: |
  V Hunt CTI Hunt — {hunt_name}
  Auto-generated by V Hunt v3.0
  Generated: {datetime.now().strftime('%Y-%m-%d')}

author: V Hunt CTI Platform
type: CLIENT

sources:
  - name: NetworkConnections
    description: Hunt for known malicious IP connections
    query: |
      SELECT * FROM connections()
      WHERE RemoteAddr IN ({json.dumps(ips)})

  - name: DNSRequests
    description: Hunt for malicious DNS queries
    query: |
      SELECT * FROM dns()
      WHERE Question.Name IN ({json.dumps(domains)})

  - name: FileHashes
    description: Hunt for known malware hashes
    query: |
      SELECT * FROM glob(globs=["C:/Windows/Temp/**", "C:/Users/**/AppData/**"])
      WHERE SHA256 IN ({json.dumps(hashes)})
"""
    _ensure_export_dir()
    ts    = datetime.now().strftime("%Y%m%d_%H%M%S")
    fname = f"vhunt_{hunt_name.replace(' ','_').lower()}_{ts}.yaml"
    fpath = os.path.join(EXPORT_DIR, fname)
    with open(fpath, "w") as f: f.write(artifact)
    return {"file": fname, "path": fpath, "artifact": artifact}
