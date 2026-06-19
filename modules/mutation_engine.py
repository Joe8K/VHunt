"""
V Hunt — Pattern Mutation Engine
═══════════════════════════════════════════════════════════════════════════════
The core intelligence behind V Hunt's "single attack → infinite variants" idea.
HOW IT WORKS:
1. You feed ONE known attack pattern (real campaign, CVE, TTP chain, malware)
2. The engine dissects it phase-by-phase across the MITRE ATT&CK kill chain
3. For each phase it asks: "What are ALL other ways to achieve this goal?"
4. It then recombines those alternatives into novel chains — never-seen attacks
5. Each variant is scored for plausibility, novelty, and danger
6. The full mutation tree is stored and can be exported as early-warning intel

The AI doesn't just generate random ideas. It:
- Grounds every mutation in real MITRE ATT&CK technique alternatives
- Cross-references your collected IOC/CVE database for evidence
- Applies attacker logic: "Would a real APT choose this path? Why?"
- Considers defensive coverage: "What defenses does this bypass?"
- Flags techniques that have NEVER appeared together in known campaigns
═══════════════════════════════════════════════════════════════════════════════
"""
import json
import os
import sys
import uuid
import sqlite3
from datetime import datetime
from typing import List, Dict, Optional, Any
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
from core.config import KEYS, get_db as _orig_get_db, MITRE_TACTICS

def get_db():
    import sqlite3, time
    for _i in range(10):
        try:
            conn = sqlite3.connect('/opt/vhunt/data/vhunt.db', timeout=120)
            conn.execute('PRAGMA journal_mode=WAL')
            conn.execute('PRAGMA busy_timeout=60000')
            conn.row_factory = sqlite3.Row
            return conn
        except sqlite3.OperationalError:
            time.sleep(2 * (_i + 1))
    return _orig_get_db()
from modules.ai_provider import call_ai, get_provider_info

# ── Model ─────────────────────────────────────────────────────────────────────
MODEL = get_provider_info()["model"]

# ── MITRE Phase Definitions ───────────────────────────────────────────────────
KILL_CHAIN_PHASES = {
    "reconnaissance":        "Gather information about the target before attacking",
    "resource-development":  "Acquire tools, infrastructure, and capabilities needed for the attack",
    "initial-access":        "Get a foothold into the target environment",
    "execution":             "Run malicious code on the target system",
    "persistence":           "Maintain access across reboots, credential changes, and disruptions",
    "privilege-escalation":  "Gain higher-level permissions (admin, SYSTEM, root)",
    "defense-evasion":       "Avoid detection by security tools and analysts",
    "credential-access":     "Steal credentials (passwords, hashes, tokens, keys)",
    "discovery":             "Learn about the environment — hosts, users, network, services",
    "lateral-movement":      "Move from compromised host to other systems in the network",
    "collection":            "Gather data of interest to attacker objectives",
    "command-and-control":   "Communicate with compromised systems to issue commands",
    "exfiltration":          "Steal data out of the target environment",
    "impact":                "Disrupt, destroy, encrypt, or manipulate target systems/data",
}

# ── DB Schema Init ─────────────────────────────────────────────────────────────
_TABLES_INITIALIZED = False

def init_mutation_tables():
    global _TABLES_INITIALIZED
    if _TABLES_INITIALIZED:
        return
    _TABLES_INITIALIZED = True
    import threading
    _lock = getattr(init_mutation_tables, "_lock", None)
    if _lock is None:
        init_mutation_tables._lock = threading.Lock()
    if not init_mutation_tables._lock.acquire(timeout=5):
        return  # Skip if locked
    """Create mutation engine database tables if they don't exist."""
    conn = get_db()
    c = conn.cursor()
    c.executescript("""
        CREATE TABLE IF NOT EXISTS mutation_seeds (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            seed_id     TEXT UNIQUE NOT NULL,
            name        TEXT NOT NULL,
            description TEXT,
            seed_type   TEXT,
            raw_input   TEXT,
            phases      TEXT,
            source_refs TEXT,
            created_at  TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS mutation_trees (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            tree_id       TEXT UNIQUE NOT NULL,
            seed_id       TEXT NOT NULL,
            total_variants INTEGER DEFAULT 0,
            depth         INTEGER DEFAULT 0,
            strategy      TEXT,
            generated_at  TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(seed_id) REFERENCES mutation_seeds(seed_id)
        );
        CREATE TABLE IF NOT EXISTS mutation_variants (
            id               INTEGER PRIMARY KEY AUTOINCREMENT,
            variant_id       TEXT UNIQUE NOT NULL,
            tree_id          TEXT NOT NULL,
            seed_id          TEXT NOT NULL,
            title            TEXT NOT NULL,
            threat_level     TEXT DEFAULT 'HIGH',
            novelty_score    INTEGER DEFAULT 0,
            danger_score     INTEGER DEFAULT 0,
            plausibility     INTEGER DEFAULT 0,
            combined_score   INTEGER DEFAULT 0,
            summary          TEXT,
            phases           TEXT,
            mitre_chain      TEXT,
            what_changed     TEXT,
            why_dangerous    TEXT,
            detection_gaps   TEXT,
            iocs_to_watch    TEXT,
            defensive_actions TEXT,
            never_seen_combo TEXT,
            reasoning        TEXT,
            mutation_type    TEXT,
            parent_variant   TEXT,
            created_at       TEXT DEFAULT CURRENT_TIMESTAMP,
            attack_walkthrough TEXT,
            defense_playbook  TEXT,
            FOREIGN KEY(tree_id) REFERENCES mutation_trees(tree_id)
        );
        CREATE TABLE IF NOT EXISTS mutation_phase_alternatives (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            seed_id      TEXT NOT NULL,
            phase        TEXT NOT NULL,
            original_ttp TEXT,
            alternatives TEXT,
            generated_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE INDEX IF NOT EXISTS idx_variants_tree   ON mutation_variants(tree_id);
        CREATE INDEX IF NOT EXISTS idx_variants_seed   ON mutation_variants(seed_id);
        CREATE INDEX IF NOT EXISTS idx_variants_score  ON mutation_variants(combined_score DESC);
        CREATE INDEX IF NOT EXISTS idx_tree_seed       ON mutation_trees(seed_id);
    """)
    # Ensure attack_walkthrough and defense_playbook columns exist (migration safety)
    try:
        c.execute("ALTER TABLE mutation_variants ADD COLUMN attack_walkthrough TEXT")
        conn.commit()
    except Exception:
        pass
    try:
        c.execute("ALTER TABLE mutation_variants ADD COLUMN defense_playbook TEXT")
        conn.commit()
    except Exception:
        pass
    conn.commit()
    conn.close()


# ── AI Client ─────────────────────────────────────────────────────────────────
def _call_ai(prompt: str, system: str = None, max_tokens: int = 4000, task: str = "mutate") -> str:
    """Single AI call — prefer Groq (70b) for mutation tasks, fall back to swarm."""
    groq_key = os.getenv("GROQ_API_KEY", "").strip()
    if groq_key and task in ("mutate", "mutate_phase"):
        try:
            from modules.ai_provider import _call_groq
            result = _call_groq(prompt, system or "", max_tokens, 0.7)
            if result and len(result) > 20:
                return result
        except Exception:
            pass
    return call_ai(prompt, system=system, max_tokens=max_tokens, task=task)


def _parse_json(text: str) -> Any:
    """Robustly parse JSON — handles markdown fences, trailing commas, truncation."""
    import re as _re

    def _strip_fences(s):
        s = s.strip()
        if s.startswith("```"):
            lines = s.split("\n")
            inner, in_block = [], False
            for line in lines:
                if line.startswith("```") and not in_block:
                    in_block = True
                    continue
                if line.startswith("```") and in_block:
                    break
                if in_block:
                    inner.append(line)
            return "\n".join(inner).strip()
        return s

    def _fix_trailing_commas(s):
        return _re.sub(r",\s*([}\]])", r"\1", s)

    def _repair_truncated(s):
        s = s.rstrip()
        for end_char in ['}', ']']:
            idx = s.rfind(end_char)
            if idx != -1:
                candidate = s[:idx+1]
                candidate = _fix_trailing_commas(candidate)
                for open_c, close_c in [('{', '}'), ('[', ']')]:
                    diff = candidate.count(open_c) - candidate.count(close_c)
                    if diff > 0:
                        candidate += close_c * diff
                try:
                    result = json.loads(candidate)
                    if result:
                        return result
                except json.JSONDecodeError:
                    continue
        return None

    t = _strip_fences(text)

    try:
        return json.loads(t)
    except json.JSONDecodeError:
        pass

    t2 = _fix_trailing_commas(t)
    try:
        return json.loads(t2)
    except json.JSONDecodeError:
        pass

    result = _repair_truncated(t2)
    if result is not None:
        return result

    for pattern in [r"\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}", r"\[[^\[\]]*(?:\[[^\[\]]*\][^\[\]]*)*\]"]:
        for match in _re.finditer(pattern, t2, _re.DOTALL):
            try:
                result = json.loads(match.group())
                if result:
                    return result
            except json.JSONDecodeError:
                continue

    raise json.JSONDecodeError("Could not parse JSON from AI response", t[:50], 0)


# ── Single-call variant generator (THE FIX) ───────────────────────────────────
def _generate_variant_with_playbook(prompt_base: str, system: str, strategy_key: str, seed_data: dict) -> list:
    """
    FIX v1.8.1: Single Groq call that generates the variant AND its full
    attack_walkthrough + defense_playbook in one shot.

    Previous implementation used 3 separate API calls (Phase 1 + Part A + Part B).
    Part A/B used the swarm fallback which often returned empty JSON, causing
    attack_walkthrough=[] and defense_playbook={} to be silently saved.

    New approach: one focused prompt to Groq llama-3.3-70b-versatile which
    handles the full schema reliably. Falls back to two-call split if needed.
    """
    import time as _time
    debug = os.getenv("VHUNT_DEBUG", "false").lower() == "true"

    phases_list = [
        {"phase": p.get("phase"), "technique": p.get("technique_id"), "name": p.get("technique_name")}
        for p in seed_data.get("phases", [])
    ]
    strategy_name = MUTATION_STRATEGIES.get(strategy_key, {}).get("name", strategy_key)
    strategy_focus = MUTATION_STRATEGIES.get(strategy_key, {}).get("focus", "")

    # ── Single comprehensive prompt ───────────────────────────────────────────
    single_prompt = f"""You are a senior red team researcher generating a novel attack variant for threat intelligence.

SEED ATTACK: {seed_data.get("name", "")}
SEED PHASES: {json.dumps(phases_list)}
KNOWN ACTORS: {", ".join(seed_data.get("known_actors", [])[:3]) or "unknown"}

MUTATION STRATEGY: {strategy_name}
STRATEGY FOCUS: {strategy_focus}

Generate 1 complete attack variant. Return ONLY a JSON array with 1 object:

[{{
  "variant_id": "MV-{uuid.uuid4().hex[:8].upper()}",
  "title": "Specific descriptive title for this variant",
  "mutation_type": "{strategy_key}",
  "threat_level": "CRITICAL",
  "scores": {{"novelty": 80, "danger": 85, "plausibility": 80, "detection_difficulty": 75}},
  "summary": "3 sentences: what is novel and dangerous about this variant",
  "phases": [
    {{
      "phase": "initial-access",
      "tactic": "Initial Access",
      "technique_id": "T1190",
      "technique_name": "Exploit Public-Facing Application",
      "description": "Detailed description of what happens in this phase",
      "changed_from_seed": true,
      "change_reason": "Why this change was made",
      "tools": ["tool1"],
      "detection_gaps": ["gap1"]
    }}
  ],
  "mitre_chain": ["T1190", "T1059"],
  "what_changed": ["Change 1 vs seed", "Change 2 vs seed"],
  "why_dangerous": "Why this variant is especially threatening",
  "never_seen_combo": "The specific technique combination never seen together in public reports",
  "detection_gaps": ["Gap 1: what existing tools miss", "Gap 2: blind spot exploited"],
  "iocs_to_watch": {{"behavioral": ["behavior1"], "network": ["pattern1"], "file": ["artifact1"]}},
  "defensive_actions": ["Action 1", "Action 2", "Action 3", "Action 4", "Action 5"],
  "early_warning_signals": ["Signal 1: what you would see before full execution", "Signal 2"],
  "reasoning": "Why the AI generated this specific variant and what makes it a realistic future threat",
  "attack_walkthrough": [
    {{
      "step": 1,
      "phase": "initial-access",
      "technique_id": "T1190",
      "technique_name": "Exploit Public-Facing Application",
      "what_happens": "Exact detailed description of what the attacker does at this step",
      "attacker_goal": "What the attacker achieves here",
      "tools_used": ["tool1", "tool2"],
      "commands_or_artifacts": "Example command, registry key, file path, or network pattern",
      "detection_opportunity": "What a defender could catch here and how",
      "if_undetected": "What happens next if this step succeeds undetected"
    }}
  ],
  "defense_playbook": {{
    "executive_summary": "2-3 sentence non-technical summary for leadership",
    "kill_chain_defense": [
      {{
        "phase": "initial-access",
        "technique_id": "T1190",
        "defense_action": "Specific action to block or detect this phase",
        "implementation": "Exactly how to implement this defense",
        "priority": "critical",
        "effort": "medium"
      }}
    ],
    "siem_rules": [
      {{
        "rule_name": "Descriptive rule name",
        "description": "What this rule detects",
        "logic": "EventID=4688 AND CommandLine CONTAINS 'powershell'",
        "platform": "Splunk",
        "severity": "high"
      }}
    ],
    "threat_hunting_queries": [
      {{
        "query_name": "Hunt name",
        "hypothesis": "What adversary behavior are we hunting for",
        "query": "index=sysmon EventCode=1 | search CommandLine=*encoded*",
        "platform": "Splunk",
        "data_sources": ["Sysmon", "Windows Event Logs"]
      }}
    ],
    "hardening_checklist": [
      {{
        "control": "Specific hardening action",
        "implementation": "Exact steps or commands",
        "mitigates": ["T1190"],
        "priority": "critical",
        "reference": "CIS Control 7.1"
      }}
    ],
    "incident_response": [
      {{
        "phase": "Detection",
        "action": "Specific IR action",
        "commands_or_steps": "Exact commands or procedure steps",
        "timing": "Immediate"
      }}
    ],
    "asset_protection_priorities": [
      {{
        "asset": "Domain Controllers",
        "threat": "How this variant targets this asset",
        "protection": "Specific protection measure",
        "urgency": "immediate"
      }}
    ]
  }}
}}]

Rules:
- attack_walkthrough must have one entry per phase (min 3 steps)
- defense_playbook.kill_chain_defense must mirror each attack phase
- siem_rules: at least 2 rules
- hardening_checklist: at least 4 items
- incident_response: cover Detection, Containment, Eradication, Recovery
- Return ONLY the JSON array, no markdown, no explanation"""

    # ── Attempt 1: Single call to Groq ────────────────────────────────────────
    try:
        raw = _call_ai(single_prompt, system, max_tokens=4000, task="mutate")
        if raw and len(raw) > 50:
            variants = _parse_json(raw)
            if isinstance(variants, list) and variants:
                # Validate the critical fields are populated
                v = variants[0]
                has_walkthrough = bool(v.get("attack_walkthrough") and len(v.get("attack_walkthrough", [])) > 0)
                has_playbook = bool(v.get("defense_playbook") and v["defense_playbook"].get("kill_chain_defense"))
                if has_walkthrough and has_playbook:
                    if debug:
                        print(f"[DBG] Single-call success for {strategy_key}: walkthrough={len(v['attack_walkthrough'])} steps")
                    return variants
                else:
                    if debug:
                        print(f"[DBG] Single-call returned variant but missing walkthrough/playbook — trying enrichment")
                    # Fall through to enrichment below, using what we have
                    return _enrich_variant(variants, system, strategy_key, debug)
    except Exception as e:
        if debug:
            print(f"[DBG] Single-call failed ({strategy_key}): {e}")

    # ── Attempt 2: Two-phase split (fallback) ─────────────────────────────────
    return _two_phase_generate(single_prompt, system, strategy_key, seed_data, phases_list, strategy_name, debug)


def _enrich_variant(variants: list, system: str, strategy_key: str, debug: bool = False) -> list:
    """
    Enrich variants that are missing attack_walkthrough or defense_playbook.
    Used as a fallback when the single-call returns an incomplete response.
    """
    import time as _time
    enriched = []

    for cv in variants:
        if not isinstance(cv, dict) or not cv.get("title"):
            continue

        phases_for_enrichment = cv.get("phases", [])[:6]
        missing_walkthrough = not cv.get("attack_walkthrough")
        missing_playbook = not (cv.get("defense_playbook") and cv["defense_playbook"].get("kill_chain_defense"))

        if not missing_walkthrough and not missing_playbook:
            enriched.append(cv)
            continue

        enrichment_prompt = f"""For this attack variant, generate the missing fields.

VARIANT TITLE: {cv.get("title", "")}
PHASES: {json.dumps(phases_for_enrichment)}

Return ONLY a JSON object with these exact keys (fill ALL of them):

{{
  "attack_walkthrough": [
    {{
      "step": 1,
      "phase": "phase-name",
      "technique_id": "T1234",
      "technique_name": "Technique Name",
      "what_happens": "Detailed description of attacker action",
      "attacker_goal": "What is achieved",
      "tools_used": ["tool1"],
      "commands_or_artifacts": "Example command or artifact",
      "detection_opportunity": "How defenders could catch this",
      "if_undetected": "What happens if missed"
    }}
  ],
  "defense_playbook": {{
    "executive_summary": "2-sentence leadership summary",
    "kill_chain_defense": [
      {{
        "phase": "phase-name",
        "technique_id": "T1234",
        "defense_action": "Specific defense action",
        "implementation": "How to implement",
        "priority": "critical",
        "effort": "medium"
      }}
    ],
    "siem_rules": [
      {{
        "rule_name": "Rule name",
        "description": "What it detects",
        "logic": "Detection logic",
        "platform": "Splunk",
        "severity": "high"
      }}
    ],
    "threat_hunting_queries": [
      {{
        "query_name": "Hunt name",
        "hypothesis": "What we are hunting",
        "query": "Search query",
        "platform": "Splunk",
        "data_sources": ["Sysmon"]
      }}
    ],
    "hardening_checklist": [
      {{
        "control": "Control name",
        "implementation": "Steps",
        "mitigates": ["T1234"],
        "priority": "high",
        "reference": "CIS Control"
      }}
    ],
    "incident_response": [
      {{
        "phase": "Detection",
        "action": "IR action",
        "commands_or_steps": "Steps",
        "timing": "Immediate"
      }}
    ],
    "asset_protection_priorities": [
      {{
        "asset": "Asset type",
        "threat": "How targeted",
        "protection": "Protection measure",
        "urgency": "immediate"
      }}
    ]
  }}
}}

Return ONLY the JSON object. No markdown."""

        _time.sleep(1)
        try:
            raw_enrich = _call_ai(enrichment_prompt, system, max_tokens=3000, task="mutate")
            if raw_enrich and len(raw_enrich) > 50:
                enrichment = _parse_json(raw_enrich)
                if isinstance(enrichment, dict):
                    if missing_walkthrough and enrichment.get("attack_walkthrough"):
                        cv["attack_walkthrough"] = enrichment["attack_walkthrough"]
                    if missing_playbook and enrichment.get("defense_playbook"):
                        cv["defense_playbook"] = enrichment["defense_playbook"]
        except Exception as e:
            if debug:
                print(f"[DBG] Enrichment failed: {e}")
            # Ensure fields always exist even if empty
            if not cv.get("attack_walkthrough"):
                cv["attack_walkthrough"] = []
            if not cv.get("defense_playbook"):
                cv["defense_playbook"] = {}

        enriched.append(cv)

    return enriched


def _two_phase_generate(prompt_base, system, strategy_key, seed_data, phases_list, strategy_name, debug):
    """
    True two-phase fallback: generate core variant first, then enrich.
    Only used when single-call fails entirely.
    """
    import time as _time

    phase1_prompt = f"""Generate 1 novel attack variant using the "{strategy_name}" mutation strategy.

SEED ATTACK: {seed_data.get("name", "")}
SEED PHASES: {json.dumps(phases_list)}
KNOWN ACTORS: {", ".join(seed_data.get("known_actors", [])[:3]) or "unknown"}

Return ONLY a JSON array with 1 object:
[{{
  "variant_id": "MV-{uuid.uuid4().hex[:8].upper()}",
  "title": "Descriptive specific title",
  "mutation_type": "{strategy_key}",
  "threat_level": "CRITICAL",
  "scores": {{"novelty": 75, "danger": 80, "plausibility": 75, "detection_difficulty": 70}},
  "summary": "3 sentences explaining what is novel and dangerous",
  "phases": [{{"phase": "initial-access", "technique_id": "T1190", "technique_name": "Name", "description": "What happens", "changed_from_seed": true, "change_reason": "Why changed"}}],
  "what_changed": ["Change 1", "Change 2"],
  "why_dangerous": "Why this is dangerous",
  "never_seen_combo": "What combination has never been seen",
  "detection_gaps": ["Gap 1", "Gap 2"],
  "iocs_to_watch": {{"behavioral": ["indicator1"], "network": ["indicator2"], "file": ["indicator3"]}},
  "defensive_actions": ["Action 1", "Action 2", "Action 3"],
  "early_warning_signals": ["Signal 1", "Signal 2"],
  "reasoning": "Why this mutation makes sense"
}}]"""

    try:
        raw1 = _call_ai(phase1_prompt, system, max_tokens=3000, task="mutate")
        if not raw1 or len(raw1) < 20:
            return []
        chain_variants = _parse_json(raw1)
        if not isinstance(chain_variants, list) or not chain_variants:
            return []
    except Exception as e:
        if debug:
            print(f"[DBG] Two-phase Phase1 failed ({strategy_key}): {e}")
        return []

    _time.sleep(1)
    return _enrich_variant(chain_variants, system, strategy_key, debug)


# ══════════════════════════════════════════════════════════════════════════════
# STEP 1 — PARSE & NORMALIZE THE SEED ATTACK
# ══════════════════════════════════════════════════════════════════════════════
def parse_seed_attack(raw_input: str, seed_type: str = "auto") -> Dict:
    """
    Take any free-form description of an attack and normalize it into a
    structured phase-by-phase chain mapped to MITRE ATT&CK.
    """
    init_mutation_tables()

    system = """You are V Hunt's Attack Pattern Parser — an expert in MITRE ATT&CK,
threat intelligence, and adversarial tradecraft. Your job is to take any attack
description and produce a precise, phase-by-phase structured representation."""

    prompt = f"""Parse this attack input into a structured kill chain.

INPUT: {raw_input}
INPUT TYPE HINT: {seed_type}

Produce a JSON object with EXACTLY this structure:
{{
  "name": "Short descriptive name for this attack pattern",
  "description": "2-3 sentence summary of what this attack does and who uses it",
  "seed_type": "campaign|malware|cve|ttp_chain|threat_actor|custom",
  "known_actors": ["actor1", "actor2"],
  "known_campaigns": ["campaign1"],
  "target_sectors": ["Finance", "Healthcare"],
  "target_regions": ["North America", "Europe"],
  "source_refs": ["reference1", "CVE-XXXX", "MITRE source"],
  "phases": [
    {{
      "phase": "initial-access",
      "tactic": "Initial Access",
      "technique_id": "T1566.001",
      "technique_name": "Spearphishing Attachment",
      "description": "Detailed description of exactly what happens in this phase",
      "tools_used": ["tool1", "tool2"],
      "detectable_by": ["email gateway", "sandbox detonation"],
      "evasion_used": "any evasion techniques in this specific step"
    }}
  ],
  "overall_goal": "What does the attacker ultimately want to achieve?",
  "sophistication": "nation-state|criminal|hacktivist|script-kiddie",
  "estimated_dwell_time": "hours|days|weeks|months",
  "key_characteristics": ["characteristic1", "characteristic2"]
}}

Include ALL phases present in the attack. If information is not explicitly stated,
infer the most likely techniques based on your knowledge of this attack/actor/malware.
Return ONLY valid JSON."""

    raw = _call_ai(prompt, system, max_tokens=3000, task='mutate_phase')
    seed_data = _parse_json(raw)

    seed_id = f"SEED-{uuid.uuid4().hex[:8].upper()}"
    conn = get_db()
    c = conn.cursor()
    c.execute("""
        INSERT OR REPLACE INTO mutation_seeds
        (seed_id, name, description, seed_type, raw_input, phases, source_refs, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        seed_id,
        seed_data.get("name", raw_input[:60]),
        seed_data.get("description", ""),
        seed_data.get("seed_type", "custom"),
        raw_input,
        json.dumps(seed_data.get("phases", [])),
        json.dumps(seed_data.get("source_refs", [])),
        datetime.utcnow().isoformat(),
    ))
    conn.commit()
    conn.close()

    seed_data["seed_id"] = seed_id
    return seed_data


# ══════════════════════════════════════════════════════════════════════════════
# STEP 2 — ENUMERATE ALTERNATIVES FOR EVERY PHASE
# ══════════════════════════════════════════════════════════════════════════════
def enumerate_phase_alternatives(seed_data: Dict) -> Dict:
    """
    For each phase in the seed attack, find ALL alternative techniques that
    could achieve the same goal — grounded in real MITRE ATT&CK knowledge.
    """
    phases = seed_data.get("phases", [])
    if not phases:
        return {}

    system = """You are V Hunt's MITRE ATT&CK expert. For any attack phase,
you enumerate every realistic alternative technique an attacker could use to
achieve the same goal — especially techniques that bypass modern defenses."""

    all_alternatives = {}

    for phase in phases:
        phase_name = phase.get("phase", "")
        phase_goal = KILL_CHAIN_PHASES.get(phase_name, "achieve the attacker's goal")
        orig_technique = phase.get("technique_id", "")
        orig_name = phase.get("technique_name", "")
        orig_tools = phase.get("tools_used", [])

        prompt = f"""For this attack phase, enumerate ALL alternative MITRE ATT&CK techniques.

PHASE: {phase_name} — {phase_goal}
ORIGINAL TECHNIQUE: {orig_technique} ({orig_name})
ORIGINAL TOOLS: {', '.join(orig_tools) if orig_tools else 'unknown'}
ATTACK CONTEXT: {seed_data.get('name', '')} — {seed_data.get('description', '')}

List alternative techniques an attacker could use INSTEAD of or IN ADDITION TO the original.
Include common, uncommon, rare, and nation-state-favored alternatives.

Return ONLY valid JSON:
{{
  "phase": "{phase_name}",
  "alternatives": [
    {{
      "technique_id": "T1566.002",
      "technique_name": "Phishing: Spearphishing Link",
      "novelty": "common",
      "stealth_level": 4,
      "complexity": "low",
      "description": "How attacker uses this in context",
      "bypasses": ["email attachment scanning"],
      "detection_difficulty": "medium"
    }}
  ]
}}
Include at least 6 alternatives. Start response with {{ and end with }}"""

        try:
            raw = _call_ai(prompt, system, max_tokens=3000, task='mutate_phase')
            alt_data = _parse_json(raw)
            all_alternatives[phase_name] = alt_data

            conn = get_db()
            c = conn.cursor()
            c.execute("""
                INSERT INTO mutation_phase_alternatives
                (seed_id, phase, original_ttp, alternatives, generated_at)
                VALUES (?, ?, ?, ?, ?)
            """, (
                seed_data.get("seed_id", ""),
                phase_name,
                orig_technique,
                json.dumps(alt_data),
                datetime.utcnow().isoformat(),
            ))
            conn.commit()
            conn.close()
        except Exception as e:
            all_alternatives[phase_name] = {"error": str(e), "phase": phase_name}

    return all_alternatives


# ══════════════════════════════════════════════════════════════════════════════
# STEP 3 — GENERATE MUTATION VARIANTS
# ══════════════════════════════════════════════════════════════════════════════

MUTATION_STRATEGIES = {
    "phase_swap": {
        "name":        "Phase Swap",
        "description": "Replace one or more phases with stealthier/novel alternatives",
        "focus":       "Select the highest-stealth alternatives for key phases",
    },
    "tool_upgrade": {
        "name":        "Tool/Technique Upgrade",
        "description": "Keep the same phases but use more advanced tools and evasion",
        "focus":       "Upgrade each technique to a harder-to-detect equivalent",
    },
    "chain_extension": {
        "name":        "Chain Extension",
        "description": "Add entirely new phases the original attack skipped",
        "focus":       "Add pre-attack reconnaissance and post-exploitation phases",
    },
    "living_off_the_land": {
        "name":        "Living-off-the-Land (LOLBin) Variant",
        "description": "Rebuild the attack using ONLY native OS tools — no custom malware",
        "focus":       "Replace every custom tool with LOLBins, scripting engines, admin tools",
    },
    "fileless": {
        "name":        "Fileless Variant",
        "description": "Reconstruct the attack to run entirely in memory — no files on disk",
        "focus":       "Memory injection, registry persistence, in-memory execution only",
    },
    "supply_chain": {
        "name":        "Supply Chain Pivot",
        "description": "Add a supply chain compromise step before the original initial access",
        "focus":       "Compromise a trusted vendor, update mechanism, or software package first",
    },
    "ai_augmented": {
        "name":        "AI-Augmented Attack",
        "description": "Imagine the same attack enhanced by attacker-side AI capabilities",
        "focus":       "AI-generated phishing, autonomous lateral movement, adaptive C2",
    },
    "sector_adapted": {
        "name":        "Sector-Adapted Variant",
        "description": "Retarget the attack specifically for a different industry vertical",
        "focus":       "Adapt TTPs for target-sector-specific software, protocols, and defenses",
    },
    "combined_threat": {
        "name":        "Combined Threat Actor Style",
        "description": "Merge TTPs from two different known threat actors into one hybrid",
        "focus":       "Take the best stealth techniques from APT + the best persistence from criminal groups",
    },
    "zero_day_chain": {
        "name":        "Zero-Day Exploitation Chain",
        "description": "Substitute patched CVEs with hypothetical next-generation zero-days in the same product categories",
        "focus":       "What would this attack look like if it used undiscovered vulnerabilities?",
    },
    "counter_forensics": {
        "name":        "Anti-Forensics Maximized",
        "description": "Rebuild the attack to leave as few traces as possible for incident responders",
        "focus":       "Log wiping, timestamp tampering, encrypted C2, track-covering at every phase",
    },
    "multi_vector": {
        "name":        "Multi-Vector Simultaneous",
        "description": "Launch multiple attack vectors simultaneously to overwhelm defenses",
        "focus":       "Coordinate phishing + exploitation + insider threat + supply chain simultaneously",
    },
}


def generate_variants(
    seed_data: Dict,
    phase_alternatives: Dict,
    strategies: List[str] = None,
    num_variants: int = 10,
    target_sector: str = None,
    target_region: str = None,
    min_novelty: str = "uncommon",
) -> Dict:
    """
    Generate N never-seen attack variants from the seed and alternatives.
    Each variant uses a different mutation strategy.
    Returns a full mutation tree with all variants scored and ranked.
    """
    init_mutation_tables()

    if strategies is None:
        strategies = list(MUTATION_STRATEGIES.keys())

    ioc_ctx = _get_ioc_context()

    system = """You are V Hunt's Attack Mutation AI — the world's most advanced
synthetic threat generator. You create plausible, never-seen attack variants
by intelligently recombining and evolving known attack patterns.

Your variants must be:
1. GROUNDED — Every technique must be a real MITRE ATT&CK technique
2. COHERENT — The phases must flow logically as a real attacker would execute them
3. NOVEL — At least one element must be something NOT seen in known campaigns
4. DANGEROUS — The variant must be a realistic, plausible threat
5. PREDICTIVE — This is an early-warning intelligence artifact, not fiction"""

    all_variants = []
    tree_id = f"TREE-{uuid.uuid4().hex[:8].upper()}"
    seed_id = seed_data.get("seed_id", "")

    strategies_to_use = strategies[:num_variants] if len(strategies) >= num_variants else strategies
    variants_per_strategy = max(1, num_variants // len(strategies_to_use))
    extra = num_variants - (variants_per_strategy * len(strategies_to_use))

    variant_count = 0

    # Parallel strategy execution — same logic, concurrent AI requests
    from concurrent.futures import ThreadPoolExecutor, as_completed as _as_completed

    def _run_one_strategy(args):
        i, strategy_key = args
        _local_variants = []
        strategy = MUTATION_STRATEGIES.get(strategy_key, {})
        count_this_strategy = variants_per_strategy + (1 if i < extra else 0)
        sector_focus = f"\nFocus this variant on attacking the {target_sector} sector." if target_sector else ""
        region_focus = f"\nFocus this variant on {target_region} targets." if target_region else ""
        _phases_list = [
            {"phase": p.get("phase"), "technique": p.get("technique_id"), "name": p.get("technique_name")}
            for p in seed_data.get("phases", [])
        ]
        prompt_context = f"""Strategy: {strategy.get('name', strategy_key)}
Seed: {seed_data.get('name', '')}
Phases: {json.dumps(_phases_list)}
Threat intel: malware={ioc_ctx.get('top_families', 'N/A')}, cves={ioc_ctx.get('exploited_cves', 'N/A')}
{sector_focus}{region_focus}
Min novelty: {min_novelty}"""
        try:
            variants = _generate_variant_with_playbook(prompt_context, system, strategy_key, seed_data)
            if not isinstance(variants, list):
                variants = [variants] if variants else []

            for v in variants[:count_this_strategy]:
                if not isinstance(v, dict):
                    continue

                v["variant_id"] = f"MV-{uuid.uuid4().hex[:8].upper()}"
                v["tree_id"]    = tree_id
                v["seed_id"]    = seed_id

                scores = v.get("scores", {})
                v["novelty_score"]  = int(scores.get("novelty", 50))
                v["danger_score"]   = int(scores.get("danger", 50))
                v["plausibility"]   = int(scores.get("plausibility", 50))
                v["combined_score"] = int(
                    v["novelty_score"] * 0.30 +
                    v["danger_score"]  * 0.40 +
                    v["plausibility"]  * 0.30
                )

                # Guarantee these fields always exist (never NULL)
                if not v.get("attack_walkthrough"):
                    v["attack_walkthrough"] = []
                if not v.get("defense_playbook"):
                    v["defense_playbook"] = {}

                all_variants.append(v)
                _local_variants.append(v)
                variant_count += 1

        except Exception as e:
            _debug = os.getenv("VHUNT_DEBUG", "false").lower() == "true"
            if _debug:
                print(f"[DBG] Variant error ({strategy_key}): {e} — retrying simplified")
            try:
                simple = f"""Generate 1 attack variant using {strategy.get('name', strategy_key)} strategy on: {seed_data.get('name', '')}.
Return ONLY a JSON array with 1 object having keys: variant_id, title, mutation_type, threat_level, scores, summary, phases, attack_walkthrough, defense_playbook, what_changed, why_dangerous, never_seen_combo, detection_gaps, iocs_to_watch, defensive_actions, early_warning_signals, reasoning.
Start with [ and end with ]."""
                raw2 = _call_ai(simple, system, max_tokens=3000, task='mutate')
                retry_list = _parse_json(raw2)
                if isinstance(retry_list, list):
                    for rv in retry_list:
                        if isinstance(rv, dict) and rv.get('title'):
                            rv['mutation_type'] = strategy_key
                            sc = rv.get('scores', {})
                            rv['novelty_score']  = int(sc.get('novelty', 65))
                            rv['danger_score']   = int(sc.get('danger', 70))
                            rv['plausibility']   = int(sc.get('plausibility', 70))
                            rv['combined_score'] = int(
                                rv['novelty_score'] * 0.30 +
                                rv['danger_score']  * 0.40 +
                                rv['plausibility']  * 0.30)
                            if not rv.get("attack_walkthrough"):
                                rv["attack_walkthrough"] = []
                            if not rv.get("defense_playbook"):
                                rv["defense_playbook"] = {}
                            all_variants.append(rv)
                            _local_variants.append(rv)
                            variant_count += 1
            except Exception as e2:
                if os.getenv("VHUNT_DEBUG", "false").lower() == "true":
                    print(f"[DBG] Retry failed ({strategy_key}): {e2}")
        return _local_variants  # return collected variants

    # Execute all strategies in parallel (max 5 concurrent AI calls)
    _parallel_results = []
    with ThreadPoolExecutor(max_workers=5) as _executor:
        _futures = {_executor.submit(_run_one_strategy, (i, sk)): sk
                    for i, sk in enumerate(strategies_to_use)}
        for _fut in _as_completed(_futures):
            try:
                _parallel_results.extend(_fut.result())
            except Exception as _pe:
                pass

    all_variants = _parallel_results[:num_variants]
    variant_count = len(all_variants)

    # Store tree metadata + all variants — single connection, retry on lock
    import time as _t
    _saved_tree = False
    for _attempt in range(10):
        try:
            conn = get_db()
            c = conn.cursor()
            c.execute("""
                INSERT INTO mutation_trees
                (tree_id, seed_id, total_variants, depth, strategy, generated_at)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                tree_id, seed_id, len(all_variants), 1,
                json.dumps(strategies_to_use),
                datetime.utcnow().isoformat(),
            ))
            # Store each variant in the SAME connection/transaction
            for v in all_variants:
                if not isinstance(v, dict) or "error" in v or not v.get("title"):
                    continue
                # Ensure walkthrough and playbook are never silently NULL
                aw = v.get("attack_walkthrough", [])
                dp = v.get("defense_playbook", {})
                if not isinstance(aw, list):
                    aw = []
                if not isinstance(dp, dict):
                    dp = {}
                try:
                    c.execute("""
                        INSERT OR REPLACE INTO mutation_variants
                        (variant_id, tree_id, seed_id, title, threat_level,
                         novelty_score, danger_score, plausibility, combined_score,
                         summary, phases, mitre_chain, what_changed, why_dangerous,
                         detection_gaps, iocs_to_watch, defensive_actions,
                         never_seen_combo, reasoning, mutation_type, created_at,
                         attack_walkthrough, defense_playbook)
                        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                    """, (
                        v.get("variant_id", f"MV-{uuid.uuid4().hex[:8].upper()}"),
                        tree_id, seed_id,
                        v.get("title", ""),
                        v.get("threat_level", "HIGH"),
                        v.get("novelty_score", 0),
                        v.get("danger_score", 0),
                        v.get("plausibility", 0),
                        v.get("combined_score", 0),
                        v.get("summary", ""),
                        json.dumps(v.get("phases", [])),
                        json.dumps(v.get("mitre_chain", [])),
                        json.dumps(v.get("what_changed", [])),
                        v.get("why_dangerous", ""),
                        json.dumps(v.get("detection_gaps", [])),
                        json.dumps(v.get("iocs_to_watch", {})),
                        json.dumps(v.get("defensive_actions", [])),
                        v.get("never_seen_combo", ""),
                        v.get("reasoning", ""),
                        v.get("mutation_type", ""),
                        datetime.utcnow().isoformat(),
                        json.dumps(aw),
                        json.dumps(dp),
                    ))
                except Exception:
                    pass
            conn.commit()
            conn.close()
            _saved_tree = True
            break
        except Exception as _le:
            try:
                conn.close()
            except Exception:
                pass
            _t.sleep(3 * (_attempt + 1))
            continue
    if not _saved_tree:
        print(f"[Mutation] WARNING: failed to save tree {tree_id} after 10 attempts")

    return {
        "tree_id":         tree_id,
        "seed_id":         seed_id,
        "seed_name":       seed_data.get("name", ""),
        "total_variants":  len([v for v in all_variants if "error" not in v]),
        "strategies_used": strategies_to_use,
        "variants":        all_variants,
        "generated_at":    datetime.utcnow().isoformat(),
        "top_variant":     all_variants[0] if all_variants else None,
    }


# ══════════════════════════════════════════════════════════════════════════════
# STEP 4 — DEEP DIVE: SECOND-GENERATION MUTATION
# ══════════════════════════════════════════════════════════════════════════════
def mutate_variant(variant_id: str, strategy: str = None, depth_note: str = "") -> Dict:
    """
    Take an already-generated variant and mutate IT further — second generation.
    """
    init_mutation_tables()

    conn = get_db()
    c = conn.cursor()
    c.execute("SELECT * FROM mutation_variants WHERE variant_id=?", (variant_id,))
    row = c.fetchone()
    conn.close()

    if not row:
        return {"error": f"Variant {variant_id} not found"}

    parent = dict(row)
    variant_as_seed = {
        "seed_id": parent["seed_id"],
        "name": f"[Depth-2] {parent['title']}",
        "description": parent.get("summary", ""),
        "phases": json.loads(parent.get("phases", "[]")),
        "sophistication": "nation-state",
        "known_actors": [],
    }

    chosen_strategy = strategy or "counter_forensics"
    tree = generate_variants(
        seed_data=variant_as_seed,
        phase_alternatives={},
        strategies=[chosen_strategy],
        num_variants=3,
    )

    conn = get_db()
    c = conn.cursor()
    for v in tree.get("variants", []):
        if "error" not in v:
            c.execute(
                "UPDATE mutation_variants SET parent_variant=? WHERE variant_id=?",
                (variant_id, v.get("variant_id", ""))
            )
    conn.commit()
    conn.close()

    tree["is_second_generation"] = True
    tree["parent_variant_id"] = variant_id
    return tree


# ══════════════════════════════════════════════════════════════════════════════
# BACKFILL — Re-enrich existing variants missing walkthrough/playbook
# ══════════════════════════════════════════════════════════════════════════════
def backfill_missing_walkthroughs(dry_run: bool = False, limit: int = 50) -> Dict:
    """
    Find all existing variants where attack_walkthrough is NULL or empty '[]'
    and re-enrich them using the Groq API.

    Run this once to fix the 36 existing variants.
    Returns a summary of what was fixed.

    Usage:
        from modules.mutation_engine import backfill_missing_walkthroughs
        result = backfill_missing_walkthroughs()
        print(result)
    """
    import time as _time
    init_mutation_tables()

    conn = get_db()
    c = conn.cursor()
    c.execute("""
        SELECT variant_id, title, phases, summary, mutation_type
        FROM mutation_variants
        WHERE attack_walkthrough IS NULL
           OR attack_walkthrough = '[]'
           OR attack_walkthrough = ''
           OR defense_playbook IS NULL
           OR defense_playbook = '{}'
           OR defense_playbook = ''
        ORDER BY combined_score DESC
        LIMIT ?
    """, (limit,))
    rows = [dict(r) for r in c.fetchall()]
    conn.close()

    total = len(rows)
    fixed = 0
    failed = 0
    skipped = 0

    print(f"[Backfill] Found {total} variants needing enrichment")

    system = """You are V Hunt's Attack Mutation AI generating defensive intelligence for existing attack variants."""

    for idx, row in enumerate(rows):
        variant_id = row["variant_id"]
        title = row["title"]
        phases_raw = row.get("phases", "[]")

        try:
            phases = json.loads(phases_raw) if phases_raw else []
        except Exception:
            phases = []

        print(f"[Backfill] [{idx+1}/{total}] {variant_id} — {title[:60]}")

        if dry_run:
            skipped += 1
            continue

        enrichment_prompt = f"""Generate attack walkthrough and defense playbook for this existing threat variant.

VARIANT TITLE: {title}
SUMMARY: {row.get("summary", "")}
PHASES: {json.dumps(phases[:6])}

Return ONLY a JSON object:
{{
  "attack_walkthrough": [
    {{
      "step": 1,
      "phase": "phase-name",
      "technique_id": "T1234",
      "technique_name": "Technique Name",
      "what_happens": "Detailed description of attacker action at this step",
      "attacker_goal": "What the attacker achieves",
      "tools_used": ["tool1", "tool2"],
      "commands_or_artifacts": "Example command, registry key, file path, or artifact",
      "detection_opportunity": "How defenders could catch this specific action",
      "if_undetected": "What the attacker does next if this step succeeds"
    }}
  ],
  "defense_playbook": {{
    "executive_summary": "2-3 sentence non-technical threat summary for leadership",
    "kill_chain_defense": [
      {{
        "phase": "phase-name",
        "technique_id": "T1234",
        "defense_action": "Specific defense action for this phase",
        "implementation": "Exactly how to implement this defense",
        "priority": "critical",
        "effort": "medium"
      }}
    ],
    "siem_rules": [
      {{
        "rule_name": "Descriptive rule name",
        "description": "What this detects",
        "logic": "Detection logic or query",
        "platform": "Splunk",
        "severity": "high"
      }},
      {{
        "rule_name": "Second rule name",
        "description": "What this detects",
        "logic": "Detection logic",
        "platform": "Elastic",
        "severity": "medium"
      }}
    ],
    "threat_hunting_queries": [
      {{
        "query_name": "Hunt hypothesis name",
        "hypothesis": "What adversary behavior we are hunting",
        "query": "index=sysmon EventCode=1 | search CommandLine=*encoded*",
        "platform": "Splunk",
        "data_sources": ["Sysmon", "Windows Event Logs"]
      }}
    ],
    "hardening_checklist": [
      {{"control": "Hardening action 1", "implementation": "Steps", "mitigates": ["T1234"], "priority": "critical", "reference": "CIS Control 4.1"}},
      {{"control": "Hardening action 2", "implementation": "Steps", "mitigates": ["T1059"], "priority": "high", "reference": "NIST SP 800-53"}},
      {{"control": "Hardening action 3", "implementation": "Steps", "mitigates": ["T1071"], "priority": "high", "reference": "CIS Control 9.2"}},
      {{"control": "Hardening action 4", "implementation": "Steps", "mitigates": ["T1078"], "priority": "medium", "reference": "CIS Control 5.1"}}
    ],
    "incident_response": [
      {{"phase": "Detection", "action": "IR action", "commands_or_steps": "Steps", "timing": "Immediate"}},
      {{"phase": "Containment", "action": "IR action", "commands_or_steps": "Steps", "timing": "Within 1hr"}},
      {{"phase": "Eradication", "action": "IR action", "commands_or_steps": "Steps", "timing": "Within 24hr"}},
      {{"phase": "Recovery", "action": "IR action", "commands_or_steps": "Steps", "timing": "Within 48hr"}}
    ],
    "asset_protection_priorities": [
      {{"asset": "Domain Controllers", "threat": "How targeted", "protection": "Protection measure", "urgency": "immediate"}},
      {{"asset": "Email Gateway", "threat": "How targeted", "protection": "Protection measure", "urgency": "this-week"}},
      {{"asset": "Endpoint Fleet", "threat": "How targeted", "protection": "Protection measure", "urgency": "this-week"}}
    ]
  }}
}}

Return ONLY the JSON object. No markdown fences."""

        _time.sleep(1.5)  # Rate limit buffer

        try:
            raw = _call_ai(enrichment_prompt, system, max_tokens=4000, task="mutate")
            if not raw or len(raw) < 50:
                print(f"[Backfill]   ✗ Empty AI response")
                failed += 1
                continue

            enrichment = _parse_json(raw)
            if not isinstance(enrichment, dict):
                print(f"[Backfill]   ✗ Non-dict response")
                failed += 1
                continue

            attack_walkthrough = enrichment.get("attack_walkthrough", [])
            defense_playbook   = enrichment.get("defense_playbook", {})

            if not attack_walkthrough:
                print(f"[Backfill]   ✗ attack_walkthrough still empty after AI call")
                failed += 1
                continue

            # Write to DB
            conn = get_db()
            c = conn.cursor()
            c.execute("""
                UPDATE mutation_variants
                SET attack_walkthrough = ?, defense_playbook = ?
                WHERE variant_id = ?
            """, (
                json.dumps(attack_walkthrough),
                json.dumps(defense_playbook),
                variant_id,
            ))
            conn.commit()
            conn.close()

            steps = len(attack_walkthrough)
            kcd   = len(defense_playbook.get("kill_chain_defense", []))
            print(f"[Backfill]   ✓ walkthrough={steps} steps, kill_chain_defense={kcd} items")
            fixed += 1

        except Exception as e:
            print(f"[Backfill]   ✗ Exception: {e}")
            failed += 1

    summary = {
        "total_found": total,
        "fixed": fixed,
        "failed": failed,
        "skipped": skipped,
        "dry_run": dry_run,
    }
    print(f"\n[Backfill] Done — fixed={fixed}, failed={failed}, skipped={skipped}/{total}")
    return summary


# ══════════════════════════════════════════════════════════════════════════════
# MAIN ENTRY POINT — Full pipeline
# ══════════════════════════════════════════════════════════════════════════════
def run_full_mutation(
    raw_input:       str,
    seed_type:       str = "auto",
    num_variants:    int = 10,
    strategies:      List[str] = None,
    target_sector:   str = None,
    target_region:   str = None,
    target_country:  str = None,
    org_size:        str = None,
    org_type:        str = None,
    min_novelty:     str = "uncommon",
    enumerate_alts:  bool = True,
    progress_cb      = None,
) -> Dict:
    """
    Full pipeline: parse → enumerate alternatives → generate all variants.
    progress_cb(step, message) is called at each stage for CLI progress display.
    """
    def _progress(step, msg):
        if progress_cb:
            progress_cb(step, msg)

    _progress(1, "Parsing and normalizing seed attack...")
    seed = parse_seed_attack(raw_input, seed_type)
    _progress(1, f"Seed parsed: {seed.get('name', '')} ({len(seed.get('phases', []))} phases)")

    phase_alts = {}
    if enumerate_alts:
        _progress(2, f"Enumerating alternatives for {len(seed.get('phases', []))} phases...")
        phase_alts = enumerate_phase_alternatives(seed)
        total_alts = sum(
            len(v.get("alternatives", []))
            for v in phase_alts.values()
            if isinstance(v, dict) and "error" not in v
        )
        _progress(2, f"Found {total_alts} alternative techniques across all phases")

    _progress(3, f"Generating {num_variants} never-seen variants...")
    tree = generate_variants(
        seed_data=seed,
        phase_alternatives=phase_alts,
        strategies=strategies,
        num_variants=num_variants,
        target_sector=target_sector,
        target_region=target_region,
        min_novelty=min_novelty,
    )
    _progress(3, f"Generated {tree.get('total_variants', 0)} variants — tree ID: {tree.get('tree_id', '')}")

    return {
        "seed":          seed,
        "phase_alts":    phase_alts,
        "tree":          tree,
        "pipeline_done": True,
        "generated_at":  datetime.utcnow().isoformat(),
    }


# ══════════════════════════════════════════════════════════════════════════════
# DB QUERY HELPERS
# ══════════════════════════════════════════════════════════════════════════════
def get_all_seeds() -> List[Dict]:
    init_mutation_tables()
    conn = get_db()
    c = conn.cursor()
    c.execute("SELECT * FROM mutation_seeds ORDER BY created_at DESC")
    rows = [dict(r) for r in c.fetchall()]
    conn.close()
    return rows


def get_tree(tree_id: str) -> Dict:
    init_mutation_tables()
    conn = get_db()
    c = conn.cursor()
    c.execute("SELECT * FROM mutation_trees WHERE tree_id=?", (tree_id,))
    tree = dict(c.fetchone() or {})
    c.execute("SELECT * FROM mutation_variants WHERE tree_id=? ORDER BY combined_score DESC", (tree_id,))
    tree["variants"] = [dict(r) for r in c.fetchall()]
    conn.close()
    return tree


def get_variant(variant_id: str) -> Dict:
    init_mutation_tables()
    conn = get_db()
    c = conn.cursor()
    c.execute("SELECT * FROM mutation_variants WHERE variant_id=?", (variant_id,))
    row = c.fetchone()
    conn.close()
    if not row:
        return {}
    v = dict(row)
    for field in ["phases", "mitre_chain", "what_changed", "detection_gaps",
                  "iocs_to_watch", "defensive_actions",
                  "attack_walkthrough", "defense_playbook"]:
        if v.get(field):
            try:
                v[field] = json.loads(v[field])
            except Exception:
                pass
    return v


def get_all_trees_for_seed(seed_id: str) -> List[Dict]:
    init_mutation_tables()
    conn = get_db()
    c = conn.cursor()
    c.execute("""
        SELECT t.*, COUNT(v.id) as variant_count
        FROM mutation_trees t
        LEFT JOIN mutation_variants v ON t.tree_id = v.tree_id
        WHERE t.seed_id=?
        GROUP BY t.tree_id
        ORDER BY t.generated_at DESC
    """, (seed_id,))
    rows = [dict(r) for r in c.fetchall()]
    conn.close()
    return rows


def get_top_variants(limit: int = 20) -> List[Dict]:
    """Get the highest-scoring variants across all trees."""
    init_mutation_tables()
    conn = get_db()
    c = conn.cursor()
    c.execute("""
        SELECT v.*, s.name as seed_name
        FROM mutation_variants v
        JOIN mutation_seeds s ON v.seed_id = s.seed_id
        ORDER BY v.combined_score DESC
        LIMIT ?
    """, (limit,))
    rows = [dict(r) for r in c.fetchall()]
    conn.close()
    return rows


def mutation_stats() -> Dict:
    init_mutation_tables()
    conn = get_db()
    c = conn.cursor()
    stats = {}
    c.execute("SELECT COUNT(*) FROM mutation_seeds");     stats["seeds"]    = c.fetchone()[0]
    c.execute("SELECT COUNT(*) FROM mutation_trees");     stats["trees"]    = c.fetchone()[0]
    c.execute("SELECT COUNT(*) FROM mutation_variants");  stats["variants"] = c.fetchone()[0]
    c.execute("SELECT AVG(combined_score) FROM mutation_variants WHERE combined_score > 0")
    avg = c.fetchone()[0]
    stats["avg_score"] = round(avg, 1) if avg else 0
    c.execute("SELECT MAX(combined_score) FROM mutation_variants")
    stats["top_score"] = c.fetchone()[0] or 0
    c.execute("SELECT COUNT(*) FROM mutation_variants WHERE novelty_score >= 80")
    stats["high_novelty"] = c.fetchone()[0]
    # Report walkthrough coverage
    c.execute("SELECT COUNT(*) FROM mutation_variants WHERE attack_walkthrough IS NOT NULL AND attack_walkthrough != '[]' AND attack_walkthrough != ''")
    stats["with_walkthrough"] = c.fetchone()[0]
    c.execute("SELECT COUNT(*) FROM mutation_variants WHERE defense_playbook IS NOT NULL AND defense_playbook != '{}' AND defense_playbook != ''")
    stats["with_playbook"] = c.fetchone()[0]
    conn.close()
    return stats


def _lookup_cve_realtime(cve_id: str) -> dict:
    """Fetch CVE details from NVD in real time if not in local DB."""
    try:
        import requests as _req
        r = _req.get(
            "https://services.nvd.nist.gov/rest/json/cves/2.0",
            params={"cveId": cve_id},
            timeout=60,
            headers={"User-Agent": "VHunt-CTI/1.0"},
        )
        if r.status_code == 200:
            data = r.json()
            vulns = data.get("vulnerabilities", [])
            if vulns:
                cve = vulns[0].get("cve", {})
                metrics = cve.get("metrics", {})
                cvss_score, severity = None, "UNKNOWN"
                for ver in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
                    if ver in metrics and metrics[ver]:
                        d = metrics[ver][0].get("cvssData", {})
                        cvss_score = d.get("baseScore")
                        severity   = d.get("baseSeverity", "UNKNOWN")
                        break
                descs = cve.get("descriptions", [])
                desc  = next((d["value"] for d in descs if d["lang"] == "en"), "")
                result = {
                    "cve_id":      cve_id,
                    "description": desc,
                    "severity":    severity,
                    "cvss_score":  cvss_score,
                    "published":   cve.get("published", ""),
                    "source":      "nvd_realtime",
                }
                try:
                    from modules.collector import store_vulns
                    store_vulns([result])
                except Exception:
                    pass
                return result
    except Exception:
        pass
    return {}


def _get_ioc_context() -> Dict:
    """Pull live context from V Hunt DB to enrich AI prompts."""
    try:
        conn = get_db()
        c = conn.cursor()
        c.execute("SELECT malware_family, COUNT(*) as cnt FROM iocs WHERE malware_family != '' GROUP BY malware_family ORDER BY cnt DESC LIMIT 10")
        families = [r[0] for r in c.fetchall() if r[0]]
        c.execute("SELECT cve_id FROM vulnerabilities WHERE in_wild=1 ORDER BY cvss_score DESC LIMIT 10")
        cves = [r[0] for r in c.fetchall() if r[0]]
        conn.close()
        return {
            "top_families":  ", ".join(families) if families else "No data collected yet",
            "exploited_cves": ", ".join(cves) if cves else "No CVEs collected yet",
        }
    except Exception:
        return {"top_families": "N/A", "exploited_cves": "N/A"}
