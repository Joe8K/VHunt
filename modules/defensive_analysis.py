"""
V Hunt — Defensive Analysis & Playbook Generator
Generates standalone defensive playbooks for any threat, actor, CVE, or TTP chain.
"""
import json
from typing import Dict, List, Optional
from modules.ai_provider import call_ai
from core.config import get_db


def _get_actor_context(actor_name: str) -> Dict:
    """Pull threat actor profile from DB if available."""
    try:
        conn = get_db()
        c = conn.cursor()
        c.execute("SELECT * FROM threat_actors WHERE name LIKE ?", (f"%{actor_name}%",))
        row = c.fetchone()
        conn.close()
        return dict(row) if row else {}
    except Exception:
        return {}


def _get_cve_context(cve_id: str) -> Dict:
    """Pull CVE details from DB if available."""
    try:
        conn = get_db()
        c = conn.cursor()
        c.execute("SELECT * FROM vulnerabilities WHERE cve_id=? LIMIT 1", (cve_id,))
        row = c.fetchone()
        conn.close()
        return dict(row) if row else {}
    except Exception:
        return {}


def _get_recent_iocs(malware_family: str, limit: int = 10) -> List:
    """Pull recent IOCs for a malware family."""
    try:
        conn = get_db()
        c = conn.cursor()
        c.execute(
            "SELECT value, type, source, confidence FROM iocs WHERE malware_family LIKE ? ORDER BY created_at DESC LIMIT ?",
            (f"%{malware_family}%", limit)
        )
        rows = [dict(r) for r in c.fetchall()]
        conn.close()
        return rows
    except Exception:
        return []


def generate_defensive_playbook(
    threat_input: str,
    input_type: str = "auto",
    sector: str = "",
    region: str = "",
    maturity: str = "intermediate",
) -> Dict:
    """
    Generate a comprehensive defensive playbook for any threat.

    Args:
        threat_input: CVE ID, actor name, malware family, TTP chain, or description
        input_type: auto/cve/actor/malware/ttp/description
        sector: Target sector for tailored advice (Finance, Healthcare, etc.)
        region: Geographic region
        maturity: Security maturity level (basic/intermediate/advanced)
    """
    # Auto-detect input type
    if input_type == "auto":
        if threat_input.upper().startswith("CVE-"):
            input_type = "cve"
        elif threat_input.upper().startswith("APT") or threat_input.upper().startswith("TA") or any(
            a in threat_input for a in ["Lazarus", "Kimsuky", "Sandworm", "LockBit", "BlackCat", "Scattered Spider"]
        ):
            input_type = "actor"
        elif threat_input.startswith("T1") or "," in threat_input and "T1" in threat_input:
            input_type = "ttp"
        else:
            input_type = "malware"

    # Enrich with DB context
    extra_context = {}
    if input_type == "cve":
        extra_context = _get_cve_context(threat_input)
    elif input_type == "actor":
        extra_context = _get_actor_context(threat_input)
    elif input_type == "malware":
        extra_context["recent_iocs"] = _get_recent_iocs(threat_input, limit=5)

    context_str = json.dumps(extra_context, indent=2)[:800] if extra_context else "No additional context available"
    sector_str = f"Target Sector: {sector}" if sector else ""
    region_str = f"Target Region: {region}" if region else ""
    maturity_str = f"Security Maturity: {maturity} (tailor controls accordingly)"

    prompt = f"""You are V Hunt's defensive security expert. Generate a comprehensive defensive playbook.

Threat: {threat_input}
Input Type: {input_type}
{sector_str}
{region_str}
{maturity_str}
DB Context: {context_str}

Generate a detailed defensive playbook as JSON:
{{
  "title": "Defensive Playbook: <threat name>",
  "threat_summary": "2-3 sentence description of the threat",
  "threat_level": "CRITICAL|HIGH|MEDIUM|LOW",
  "affected_systems": ["system1", "system2"],
  "kill_chain_defense": [
    {{
      "phase": "Initial Access|Execution|Persistence|...",
      "technique": "MITRE technique name",
      "technique_id": "T1xxx",
      "defensive_controls": ["control1", "control2"],
      "implementation": "How to implement these controls",
      "detection_rule": "Sigma/Splunk detection logic"
    }}
  ],
  "immediate_actions": ["action1 (do within 24h)", "action2"],
  "short_term_actions": ["action1 (do within 1 week)", "action2"],
  "long_term_actions": ["action1 (do within 1 month)", "action2"],
  "detection_signatures": [
    {{"type": "Sigma|Splunk|KQL", "name": "rule name", "logic": "detection logic"}}
  ],
  "threat_hunting_queries": [
    {{"hypothesis": "hunting hypothesis", "query": "actual query", "platform": "Splunk|Elastic|KQL"}}
  ],
  "hardening_checklist": [
    {{"control": "control name", "priority": "HIGH|MEDIUM|LOW", "reference": "CIS/NIST ref", "steps": "implementation steps"}}
  ],
  "iocs_to_block": {{"ips": [], "domains": [], "hashes": [], "patterns": []}},
  "incident_response": {{
    "detection": "How to detect if you are compromised",
    "containment": "Immediate containment steps",
    "eradication": "Remove threat from environment",
    "recovery": "Restore normal operations",
    "lessons_learned": "Post-incident improvements"
  }},
  "executive_summary": "Non-technical 3-sentence summary for leadership",
  "references": ["ref1", "ref2"]
}}
Return ONLY valid JSON."""

    try:
        raw = call_ai(prompt, max_tokens=6000, task="predict")
        from modules.ai_engine import _extract_json
        playbook = _extract_json(raw)

        # Store in DB — non-blocking, return playbook even if save fails
        try:
            import time as _pt
            for _att in range(3):
                try:
                    conn = get_db()
                    c = conn.cursor()
                    c.execute(
                        "INSERT INTO reports (title, report_type, content, summary, tags, severity) VALUES (?,?,?,?,?,?)",
                        (
                            playbook.get("title", f"Playbook: {threat_input}"),
                            "defensive_playbook",
                            json.dumps(playbook),
                            playbook.get("threat_summary", ""),
                            json.dumps(["playbook", input_type, threat_input]),
                            playbook.get("threat_level", "HIGH"),
                        )
                    )
                    playbook["playbook_id"] = c.lastrowid
                    conn.commit()
                    conn.close()
                    break
                except Exception:
                    try: conn.close()
                    except: pass
                    _pt.sleep(2)
        except Exception:
            pass
        return playbook
    except Exception as e:
        return {"error": str(e)}


def generate_hunting_queries(
    hypothesis: str,
    platform: str = "splunk",
    context: str = "",
) -> Dict:
    """Generate threat hunting queries for a given hypothesis."""

    prompt = f"""You are a threat hunting expert. Generate practical threat hunting queries.

Hypothesis: {hypothesis}
Platform: {platform}
Context: {context}

Return as JSON:
{{
  "hypothesis": "{hypothesis}",
  "platform": "{platform}",
  "queries": [
    {{
      "name": "query name",
      "description": "what this detects",
      "query": "actual {platform} query",
      "expected_output": "what results indicate compromise",
      "false_positive_rate": "LOW|MEDIUM|HIGH",
      "false_positive_notes": "common benign triggers"
    }}
  ],
  "data_sources_needed": ["source1", "source2"],
  "prerequisite_logging": ["log1", "log2"],
  "triage_steps": ["step1", "step2"]
}}
Return ONLY valid JSON."""

    try:
        raw = call_ai(prompt, max_tokens=6000, task="report")
        from modules.ai_engine import _extract_json
        return _extract_json(raw)
    except Exception as e:
        return {"error": str(e)}
