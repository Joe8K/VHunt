"""
V Hunt — Adversary Emulation Planner
Generates purple team exercise plans based on threat actor TTPs.
Helps defenders validate detection and response capabilities.
"""
import json
from typing import Dict, List
from core.config import get_db, init_db


def get_actor_profile(actor_name: str) -> Dict:
    """Get threat actor from DB."""
    init_db()
    conn = get_db()
    c = conn.cursor()
    c.execute("""
        SELECT * FROM threat_actors
        WHERE name LIKE ? OR aliases LIKE ?
        LIMIT 1
    """, (f"%{actor_name}%", f"%{actor_name}%"))
    row = c.fetchone()
    conn.close()
    return dict(row) if row else {}


def get_mitre_details(technique_ids: List[str]) -> List[Dict]:
    """Get MITRE technique details from DB."""
    init_db()
    conn = get_db()
    c = conn.cursor()
    results = []
    for tid in technique_ids:
        c.execute("""
            SELECT technique_id, name, description, tactic, platforms, detection, data_sources
            FROM mitre_techniques WHERE technique_id=?
        """, (tid,))
        row = c.fetchone()
        if row:
            results.append(dict(row))
    conn.close()
    return results


def generate_emulation_plan(
    actor_name: str,
    target_sector: str = "",
    target_platform: str = "windows",
    scope: str = "full",  # full/initial_access/persistence/lateral
) -> Dict:
    """
    Generate a purple team exercise plan for a threat actor.
    Includes test procedures, expected detections, and validation steps.
    """
    from modules.ai_provider import call_ai
    from modules.ai_engine import _extract_json

    # Get actor profile
    actor = get_actor_profile(actor_name)
    if not actor:
        return {"error": f"Threat actor '{actor_name}' not found in DB. Run: vhunt collect --all"}

    # Parse TTPs
    try:
        ttps = json.loads(actor.get("ttps") or "[]")
    except Exception:
        ttps = []

    # Get MITRE details for each TTP
    mitre_details = get_mitre_details(ttps[:10])

    # Build context
    actor_ctx = {
        "name": actor.get("name", ""),
        "origin": actor.get("origin", ""),
        "motivation": actor.get("motivation", ""),
        "sectors": json.loads(actor.get("sectors") or "[]"),
        "ttps": ttps,
        "description": (actor.get("description") or "")[:300],
    }

    mitre_ctx = [{
        "id": t["technique_id"],
        "name": t["name"],
        "tactic": t["tactic"],
        "detection": (t["detection"] or "")[:200],
    } for t in mitre_details]

    prompt = f"""You are a purple team lead and adversary emulation expert. Generate a detailed exercise plan.

Threat Actor: {actor_ctx['name']}
Origin: {actor_ctx['origin']}
Motivation: {actor_ctx['motivation']}
Known TTPs: {json.dumps(ttps)}
Target Sector: {target_sector or 'General'}
Target Platform: {target_platform}
Exercise Scope: {scope}
MITRE Details: {json.dumps(mitre_ctx, indent=2)[:1500]}

Generate a complete purple team exercise plan as JSON:
{{
  "exercise_title": "Purple Team Exercise: {actor_ctx['name']} Simulation",
  "actor_summary": "Brief actor description for exercise briefing",
  "threat_level": "CRITICAL|HIGH|MEDIUM",
  "duration_days": 1-5,
  "prerequisites": ["tool1", "tool2"],
  "test_phases": [
    {{
      "phase": "Phase name (e.g. Initial Access)",
      "technique_id": "T1xxx",
      "technique_name": "Technique name",
      "objective": "What we are testing",
      "emulation_steps": [
        {{
          "step": 1,
          "action": "Specific action to perform",
          "tool": "Atomic Red Team test ID or legitimate admin tool",
          "command_example": "Invoke-AtomicTest T1xxx or generic PowerShell admin command",
          "target": "What system/service to target"
        }}
      ],
      "expected_detections": [
        {{
          "detection_name": "Alert name",
          "data_source": "Windows Event Log/EDR/Network/etc",
          "event_id": "4688/4625/etc or N/A",
          "detection_logic": "What to look for"
        }}
      ],
      "validation": "How to confirm detection fired",
      "if_not_detected": "Remediation recommendation"
    }}
  ],
  "atomic_red_team_tests": [
    {{
      "technique_id": "T1xxx",
      "test_name": "Atomic Red Team test name",
      "command": "Invoke-AtomicTest T1xxx -TestName 'name'"
    }}
  ],
  "success_criteria": ["criterion1", "criterion2"],
  "reporting_template": "Brief IR report structure for findings",
  "defensive_gaps": ["gap1", "gap2"],
  "recommended_controls": ["control1", "control2"]
}}
Return ONLY valid JSON."""

    try:
        raw = call_ai(prompt, max_tokens=6000, task="report")
        plan = _extract_json(raw)
        plan["actor"] = actor_ctx
        plan["generated_at"] = __import__("datetime").datetime.now().isoformat()

        # Store as report
        conn = get_db()
        c = conn.cursor()
        c.execute("""
            INSERT INTO reports (title, report_type, content, summary, tags, severity)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            plan.get("exercise_title", f"Emulation: {actor_name}"),
            "adversary_emulation",
            json.dumps(plan),
            plan.get("actor_summary", ""),
            json.dumps(["emulation", actor_name, target_platform]),
            plan.get("threat_level", "HIGH"),
        ))
        plan["plan_id"] = c.lastrowid
        conn.commit()
        conn.close()
        return plan
    except Exception as e:
        return {"error": str(e)}


def list_emulation_plans() -> List[Dict]:
    """List all saved emulation plans."""
    init_db()
    conn = get_db()
    c = conn.cursor()
    c.execute("""
        SELECT id, title, severity, created_at, summary
        FROM reports WHERE report_type='adversary_emulation'
        ORDER BY created_at DESC
    """)
    rows = [dict(r) for r in c.fetchall()]
    conn.close()
    return rows
