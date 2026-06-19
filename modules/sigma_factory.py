"""
V Hunt — Sigma Rule Factory
Generate exportable Sigma detection rules from IOCs, TTPs, and mutation variants.
"""
import json
import re
import yaml
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Optional
from modules.ai_provider import call_ai
from modules.ai_engine import _extract_json
from core.config import get_db, init_db

SIGMA_DIR = Path(__file__).parent.parent / "sigma"
SIGMA_DIR.mkdir(exist_ok=True)


def _sanitize_title(title: str) -> str:
    return re.sub(r'[^a-zA-Z0-9_\- ]', '', title)[:80]


def _make_rule_id() -> str:
    import uuid
    return str(uuid.uuid4())


def ioc_to_sigma(ioc_value: str, ioc_type: str, malware_family: str = "",
                 source: str = "", confidence: int = 70) -> Dict:
    """Generate Sigma rule from a single IOC."""

    # Build detection logic based on type
    if ioc_type in ("ip", "ipv4", "ipv6"):
        detection_template = {
            "selection": {
                "DestinationIp": ioc_value
            },
            "condition": "selection"
        }
        logsource = {"category": "network_connection", "product": "windows"}
        title = f"Network Connection to Malicious IP {ioc_value}"
        tags = ["attack.command_and_control", "attack.t1071"]

    elif ioc_type in ("domain", "hostname"):
        detection_template = {
            "selection": {
                "query|contains": ioc_value
            },
            "condition": "selection"
        }
        logsource = {"category": "dns"}
        title = f"DNS Query to Malicious Domain {ioc_value}"
        tags = ["attack.command_and_control", "attack.t1071.001"]

    elif ioc_type in ("url",):
        detection_template = {
            "selection": {
                "c-uri|contains": ioc_value[:100]
            },
            "condition": "selection"
        }
        logsource = {"category": "proxy"}
        title = f"HTTP Request to Malicious URL"
        tags = ["attack.command_and_control", "attack.t1071.001"]

    elif ioc_type in ("hash", "sha256_hash", "filehash-sha256"):
        detection_template = {
            "selection": {
                "Hashes|contains": ioc_value
            },
            "condition": "selection"
        }
        logsource = {"category": "process_creation", "product": "windows"}
        title = f"Malicious File Hash Detected"
        tags = ["attack.execution", "attack.t1204.002"]

    elif ioc_type in ("md5_hash", "filehash-md5"):
        detection_template = {
            "selection": {
                "md5": ioc_value
            },
            "condition": "selection"
        }
        logsource = {"category": "process_creation", "product": "windows"}
        title = f"Malicious MD5 Hash Detected"
        tags = ["attack.execution", "attack.t1204.002"]

    else:
        detection_template = {
            "selection": {
                "value|contains": ioc_value
            },
            "condition": "selection"
        }
        logsource = {"category": "generic"}
        title = f"Malicious Indicator Detected: {ioc_value[:40]}"
        tags = ["attack.impact"]

    if malware_family:
        title = f"{malware_family} — {title}"

    level = "high" if confidence >= 80 else "medium" if confidence >= 60 else "low"

    rule = {
        "title": _sanitize_title(title),
        "id": _make_rule_id(),
        "status": "experimental",
        "description": f"Detects {ioc_type} IOC {ioc_value[:60]} associated with {malware_family or 'unknown malware'}. Source: {source}. Confidence: {confidence}%",
        "references": [f"https://otx.alienvault.com/indicator/{ioc_type}/{ioc_value}"],
        "author": "V Hunt CTI Platform",
        "date": datetime.now().strftime("%Y/%m/%d"),
        "modified": datetime.now().strftime("%Y/%m/%d"),
        "tags": tags,
        "logsource": logsource,
        "detection": detection_template,
        "falsepositives": ["Legitimate traffic to this indicator (verify before blocking)"],
        "level": level,
    }
    return rule


def ttp_to_sigma(technique_id: str, technique_name: str = "") -> Dict:
    """Generate Sigma rule from MITRE technique ID."""

    # Lookup technique in DB
    init_db()
    conn = get_db()
    c = conn.cursor()
    c.execute("""
        SELECT name, description, detection, platforms, data_sources
        FROM mitre_techniques WHERE technique_id=?
    """, (technique_id,))
    row = c.fetchone()
    conn.close()

    if row:
        name = row["name"]
        description = (row["description"] or "")[:200]
        detection_hint = row["detection"] or ""
        platforms = json.loads(row["platforms"] or "[]")
    else:
        name = technique_name or technique_id
        description = f"Detection for MITRE ATT&CK technique {technique_id}"
        detection_hint = ""
        platforms = ["windows"]

    product = "windows" if "Windows" in platforms else "linux" if "Linux" in platforms else "windows"

    rule = {
        "title": _sanitize_title(f"Potential {technique_id} {name} Activity"),
        "id": _make_rule_id(),
        "status": "experimental",
        "description": f"Detects potential {technique_id} ({name}) activity. {description}",
        "references": [f"https://attack.mitre.org/techniques/{technique_id.replace('.','/')}/"],
        "author": "V Hunt CTI Platform",
        "date": datetime.now().strftime("%Y/%m/%d"),
        "tags": [f"attack.{technique_id.lower().replace('.','_')}"],
        "logsource": {"category": "process_creation", "product": product},
        "detection": {
            "selection": {
                "CommandLine|contains": [technique_id]
            },
            "condition": "selection",
        },
        "falsepositives": ["Legitimate administrative activity"],
        "level": "medium",
    }
    return rule


def ai_generate_sigma(
    threat_input: str,
    input_type: str = "ioc",
    context: str = "",
    platform: str = "windows",
) -> List[Dict]:
    """Use AI to generate comprehensive Sigma rules for any threat."""

    prompt = f"""You are a senior SOC engineer and Sigma rule expert. Generate production-ready Sigma detection rules.

Threat: {threat_input}
Input Type: {input_type}
Platform: {platform}
Context: {context}

Generate 2-3 Sigma rules in JSON format (will be converted to YAML).
Each rule must follow the Sigma specification exactly:

Return as JSON array:
[
  {{
    "title": "Descriptive rule title",
    "id": "generate-a-uuid-here",
    "status": "experimental",
    "description": "What this rule detects and why",
    "references": ["https://..."],
    "author": "V Hunt CTI Platform",
    "date": "{datetime.now().strftime('%Y/%m/%d')}",
    "tags": ["attack.tXXXX", "attack.tactic"],
    "logsource": {{
      "category": "process_creation|network_connection|dns|proxy|file_event",
      "product": "{platform}"
    }},
    "detection": {{
      "selection": {{
        "FieldName|modifier": ["value1", "value2"]
      }},
      "filter": {{
        "Image|startswith": ["C:\\\\Windows\\\\System32\\\\"]
      }},
      "condition": "selection and not filter"
    }},
    "fields": ["CommandLine", "Image", "ParentImage"],
    "falsepositives": ["Known false positive scenario"],
    "level": "high|medium|low|critical"
  }}
]

Rules must be specific, actionable, and follow real Sigma field names.
Return ONLY valid JSON array."""

    try:
        raw = call_ai(prompt, max_tokens=4000, task="report")
        # Handle array response
        text = raw.strip()
        if text.startswith("```"):
            text = re.sub(r"^```(?:json)?\s*", "", text, flags=re.MULTILINE)
            text = re.sub(r"\s*```$", "", text, flags=re.MULTILINE)
            text = text.strip()
        rules = json.loads(text)
        if isinstance(rules, dict):
            rules = [rules]
        return rules
    except Exception as e:
        return [{"error": str(e), "raw": raw[:200] if 'raw' in dir() else ""}]


def save_sigma_rule(rule: Dict, filename: str = None) -> Path:
    """Save Sigma rule as YAML file."""
    if not filename:
        safe_title = re.sub(r'[^a-zA-Z0-9_]', '_', rule.get('title', 'rule'))[:50]
        filename = f"{safe_title}.yml"

    filepath = SIGMA_DIR / filename
    with open(filepath, "w") as f:
        yaml.dump(rule, f, default_flow_style=False, allow_unicode=True, sort_keys=False)
    return filepath


def generate_rules_for_ioc_db(limit: int = 200, min_confidence: int = 70) -> List[Path]:
    """Generate Sigma rules for high-confidence IOCs from DB."""
    init_db()
    conn = get_db()
    c = conn.cursor()
    c.execute("""
        SELECT value, type, source, confidence, malware_family
        FROM iocs
        WHERE confidence >= ? AND malware_family != '' AND malware_family IS NOT NULL
        AND malware_family NOT IN ('Unknown malware', 'Unknown')
        ORDER BY confidence DESC, decay_score DESC
        LIMIT ?
    """, (min_confidence, limit))
    rows = [dict(r) for r in c.fetchall()]
    conn.close()

    saved = []
    seen = set()
    for ioc in rows:
        key = f"{ioc['type']}_{ioc['value']}"
        if key in seen:
            continue
        seen.add(key)
        rule = ioc_to_sigma(
            ioc_value=ioc["value"],
            ioc_type=ioc["type"],
            malware_family=ioc["malware_family"],
            source=ioc["source"],
            confidence=ioc["confidence"] or 70,
        )
        safe = re.sub(r'[^a-zA-Z0-9_]', '_', ioc["malware_family"])[:30]
        fname = f"{safe}_{ioc['type']}_{ioc['value'][:20].replace('/','_')}.yml"
        path = save_sigma_rule(rule, fname)
        saved.append(path)

    return saved


def list_sigma_rules() -> List[Dict]:
    """List all generated Sigma rules."""
    rules = []
    for f in sorted(SIGMA_DIR.glob("*.yml")):
        try:
            with open(f) as fp:
                rule = yaml.safe_load(fp)
            rules.append({
                "filename": f.name,
                "title": rule.get("title", ""),
                "level": rule.get("level", ""),
                "status": rule.get("status", ""),
                "date": rule.get("date", ""),
                "tags": rule.get("tags", []),
                "size": f.stat().st_size,
            })
        except Exception:
            pass
    return rules
