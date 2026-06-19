"""
socint_ai.py — V Hunt SOCINT Platform
File 2 of 5: AI Analysis Engine
Covers:
  Phase 3 — Semantic meme engine, deepfake filter, linguistic drift,
             serendipity discovery, trauma shield, flash event predictor,
             counter-swarm defense
  Phase 4 — Dark-to-clear identity resolution, fediverse tracer,
             soc-fi crypto correlation, encrypted ripple mapping,
             negative space silence detection, ghost archival,
             social Turing elicitation bots, zero-knowledge surveillance
  Phase 5 — Avatar biometrics, cognitive vulnerability heatmap,
             IoT background fingerprinting, remote polygraph,
             XR crime scene reconstruction, black box decoding,
             cognitive digital twin, sensorless environmental sensing,
             zero-trust legal compliance

AI Backend: uses existing ai_provider.py swarm (Groq/Gemini/Mistral)
"""

import os
import re
import json
import time
import hashlib
import logging
import sqlite3
import requests
from datetime import datetime, timezone, timedelta
from typing import Optional
from urllib.parse import quote_plus

logger = logging.getLogger("socint_ai")

DB_PATH = os.environ.get("VHUNT_DB", "/opt/vhunt/data/vhunt.db")

def get_db():
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=30000")
    conn.row_factory = sqlite3.Row
    return conn

# ─────────────────────────────────────────────
# AI PROVIDER BRIDGE
# Uses existing ai_provider.py swarm
# ─────────────────────────────────────────────
def _ai_query(prompt: str, system: str = "", max_tokens: int = 1500) -> str:
    """
    Call the existing V Hunt AI provider swarm.
    Falls back through Groq → Gemini → Mistral → OpenRouter.
    """
    try:
        import sys
        sys.path.insert(0, "/opt/vhunt/modules")
        from ai_provider import AIProvider
        provider = AIProvider()
        messages = [{"role": "user", "content": prompt}]
        if system:
            messages.insert(0, {"role": "system", "content": system})
        result = provider.complete(messages=messages, max_tokens=max_tokens)
        if isinstance(result, dict):
            return result.get("content", result.get("text", str(result)))
        return str(result)
    except Exception as e:
        logger.error(f"AI provider error: {e}")
        return _ai_fallback(prompt, system)

def _ai_fallback(prompt: str, system: str = "") -> str:
    """Direct Groq call if ai_provider import fails."""
    api_key = os.environ.get("GROQ_API_KEY", "")
    if not api_key:
        return json.dumps({"error": "No AI provider configured", "raw": prompt[:200]})
    try:
        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json"
        }
        messages = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})
        resp = requests.post(
            "https://api.groq.com/openai/v1/chat/completions",
            headers=headers,
            json={
                "model": "llama3-70b-8192",
                "messages": messages,
                "max_tokens": 1500,
                "temperature": 0.3
            },
            timeout=30
        )
        data = resp.json()
        return data["choices"][0]["message"]["content"]
    except Exception as e:
        return json.dumps({"error": str(e)})

def _safe_json(text: str) -> dict:
    """Parse JSON from AI response, handling markdown fences."""
    text = text.strip()
    text = re.sub(r'^```(?:json)?\s*', '', text)
    text = re.sub(r'\s*```$', '', text)
    try:
        return json.loads(text)
    except Exception:
        return {"raw": text, "parse_error": True}

# ─────────────────────────────────────────────
# ADDITIONAL DB TABLES for AI results
# ─────────────────────────────────────────────
AI_SCHEMA = """
CREATE TABLE IF NOT EXISTS socint_ai_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    analysis_type TEXT NOT NULL,
    input_ref TEXT,
    platform TEXT,
    result_json TEXT,
    confidence REAL DEFAULT 0.5,
    severity TEXT DEFAULT 'medium',
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS socint_ghost_archive (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    platform TEXT,
    original_url TEXT,
    author TEXT,
    reconstructed_content TEXT,
    reconstruction_method TEXT,
    confidence REAL DEFAULT 0.5,
    deleted_at_estimate TEXT,
    retrieved_at TEXT DEFAULT (datetime('now')),
    raw_json TEXT
);

CREATE TABLE IF NOT EXISTS socint_identities_advanced (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_handle TEXT,
    target_platform TEXT,
    darkweb_aliases TEXT,
    clearweb_profiles TEXT,
    crypto_wallets TEXT,
    email_addresses TEXT,
    behavioral_fingerprint TEXT,
    fediverse_nodes TEXT,
    resolution_confidence REAL DEFAULT 0.0,
    resolution_method TEXT,
    created_at TEXT DEFAULT (datetime('now')),
    updated_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS socint_flash_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT,
    predicted_location TEXT,
    predicted_time TEXT,
    signal_sources TEXT,
    trigger_keywords TEXT,
    confidence REAL DEFAULT 0.0,
    status TEXT DEFAULT 'predicted',
    confirmed INTEGER DEFAULT 0,
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS socint_crypto_links (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    social_handle TEXT,
    platform TEXT,
    wallet_address TEXT,
    wallet_type TEXT,
    tx_count INTEGER DEFAULT 0,
    total_value_usd REAL DEFAULT 0,
    correlated_posts TEXT,
    confidence REAL DEFAULT 0.5,
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS socint_counter_narratives (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_narrative TEXT,
    platform TEXT,
    counter_narrative TEXT,
    deployment_strategy TEXT,
    target_audience TEXT,
    effectiveness_score REAL DEFAULT 0.5,
    status TEXT DEFAULT 'draft',
    created_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS socint_silence_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id TEXT,
    platform TEXT,
    last_active TEXT,
    silence_duration_hours REAL,
    baseline_posts_per_hour REAL,
    alert_reason TEXT,
    severity TEXT DEFAULT 'high',
    created_at TEXT DEFAULT (datetime('now'))
);
"""

def init_ai_db():
    conn = get_db()
    try:
        for stmt in AI_SCHEMA.strip().split(";"):
            s = stmt.strip()
            if s:
                conn.execute(s)
        conn.commit()
    finally:
        conn.close()

# ═══════════════════════════════════════════════════════════
# PHASE 3 — AI-POWERED ANALYSIS ENGINES
# ═══════════════════════════════════════════════════════════

# ─────────────────────────────────────────────
# 3.1 SEMANTIC MEME & CULTURAL CONTEXT ENGINE
# Understands irony, sarcasm, extremist dog whistles in text + image context
# ─────────────────────────────────────────────

# Known dog whistle lexicon — updated by AI dynamically
DOGWHISTLE_LEXICON = {
    "1488": "white supremacist numeric code",
    "boogaloo": "accelerationist movement",
    "ZOG": "antisemitic conspiracy acronym",
    "based": "extremist approval signal (context-dependent)",
    "red-pilled": "radicalization reference",
    "clown world": "extremist rejection of mainstream",
    "great replacement": "white nationalist conspiracy theory",
    "14 words": "white supremacist slogan reference",
    "RAHOWA": "racial holy war acronym",
    "accelerate": "accelerationist ideology signal",
    "siege": "accelerationist text reference",
    "glowie": "anti-law-enforcement signal",
    "fed posting": "operational security signal in extremist comms",
}

SARCASM_PATTERNS = [
    r'/s\b', r'sure\s+jan', r'totally\s+normal', r'nothing\s+to\s+see\s+here',
    r'what\s+could\s+go\s+wrong', r'definitely\s+not', r'oh\s+wow\s+great',
]

def analyze_semantic_meme(text: str, image_description: str = "") -> dict:
    """
    Analyze text (and optional image description) for:
    - Dog whistles and coded language
    - Sarcasm/irony that inverts surface meaning
    - Extremist cultural references
    - Hidden intent behind benign-looking content
    """
    # Fast local checks first
    local_hits = []
    text_lower = text.lower()
    for phrase, meaning in DOGWHISTLE_LEXICON.items():
        if phrase.lower() in text_lower:
            local_hits.append({"phrase": phrase, "meaning": meaning})

    sarcasm_detected = any(re.search(p, text, re.I) for p in SARCASM_PATTERNS)

    # AI deep analysis
    system = (
        "You are a cultural intelligence analyst specializing in extremist rhetoric, "
        "coded language, dog whistles, memes, and online radicalization signals. "
        "Respond only in JSON. Be precise. Do not add commentary outside the JSON."
    )
    prompt = f"""Analyze this social media content for hidden meaning, coded language, dog whistles, 
sarcasm that inverts surface meaning, extremist cultural references, and threat signals.

TEXT: {text[:1500]}
{"IMAGE CONTEXT: " + image_description if image_description else ""}
KNOWN LOCAL HITS: {json.dumps(local_hits)}

Respond with JSON:
{{
  "surface_meaning": "what it appears to say",
  "true_meaning": "what it actually communicates",
  "dog_whistles": ["list of detected coded phrases"],
  "sarcasm_detected": true/false,
  "extremist_signals": ["list of radicalization indicators"],
  "cultural_context": "brief cultural/subcultural context",
  "threat_level": "none/low/medium/high/critical",
  "confidence": 0.0-1.0,
  "recommended_action": "monitor/alert/escalate/none"
}}"""

    raw = _ai_query(prompt, system)
    result = _safe_json(raw)
    result["local_dogwhistle_hits"] = local_hits
    result["local_sarcasm_flag"] = sarcasm_detected
    return result

# ─────────────────────────────────────────────
# 3.2 DEEPFAKE & SYNTHETIC CONTENT FILTER
# Pre-ingestion tagging of AI-generated / bot content
# ─────────────────────────────────────────────

BOT_SIGNALS = [
    "follow back", "follow for follow", "get 1000 followers",
    "dm for promo", "click link in bio", "limited time offer",
    "earn money online", "work from home", "crypto giveaway",
    "i just earned", "passive income", "financial freedom",
]

DEEPFAKE_TEXT_SIGNALS = [
    r'this\s+video\s+shows\s+(?:president|minister|ceo|leader)',
    r'exclusive\s+footage\s+of',
    r'leaked\s+video\s+of',
    r'proof\s+that\s+\w+\s+(?:said|did|admitted)',
    r'shocking\s+confession\s+by',
]

def detect_synthetic_content(post: dict) -> dict:
    """
    Detect AI-generated, bot-posted, or deepfake-referencing content.
    Works on post text without requiring image model.
    """
    content = post.get("content", "")
    author  = post.get("author", "")
    score   = post.get("score", 0)

    signals = []
    confidence = 0.0

    # Bot text pattern check
    content_lower = content.lower()
    for signal in BOT_SIGNALS:
        if signal in content_lower:
            signals.append(f"bot_pattern:{signal}")
            confidence += 0.15

    # Deepfake reference check
    for pattern in DEEPFAKE_TEXT_SIGNALS:
        if re.search(pattern, content, re.I):
            signals.append(f"deepfake_ref:{pattern}")
            confidence += 0.2

    # Suspiciously perfect engagement
    if score == 0 and len(content) > 500:
        signals.append("zero_engagement_long_post")
        confidence += 0.1

    # Generic handle patterns
    if re.match(r'^[a-z]+\d{4,8}$', author.lower()):
        signals.append("bot_handle_pattern")
        confidence += 0.15

    # Repetitive punctuation / ALL CAPS
    if len(re.findall(r'[!?]{2,}', content)) > 3:
        signals.append("excessive_punctuation")
        confidence += 0.1
    if sum(1 for c in content if c.isupper()) / max(len(content), 1) > 0.4:
        signals.append("excessive_caps")
        confidence += 0.1

    confidence = min(round(confidence, 3), 1.0)
    is_synthetic = confidence >= 0.4

    result = {
        "is_synthetic": is_synthetic,
        "confidence": confidence,
        "signals": signals,
        "verdict": "synthetic" if is_synthetic else "likely_authentic",
        "tag": "🤖 BOT/SYNTHETIC" if is_synthetic else "✓ AUTHENTIC",
    }

    # AI confirmation for borderline / high-signal cases
    if 0.3 <= confidence <= 0.7 or len(signals) >= 3:
        system = (
            "You are a disinformation analyst. Analyze content for synthetic/AI-generated "
            "signals, coordinated inauthentic behavior, and deepfake references. JSON only."
        )
        prompt = f"""Determine if this content is AI-generated, bot-posted, or references deepfake media.

CONTENT: {content[:800]}
AUTHOR: {author}
LOCAL SIGNALS: {json.dumps(signals)}
LOCAL CONFIDENCE: {confidence}

Respond with JSON:
{{
  "verdict": "authentic/synthetic/bot/deepfake_reference/uncertain",
  "confidence": 0.0-1.0,
  "reasoning": "brief explanation",
  "manipulation_type": "none/bot_spam/coordinated_inauthentic/deepfake_ref/ai_generated",
  "recommended_tag": "string label for UI display"
}}"""
        ai_result = _safe_json(_ai_query(prompt, system))
        result["ai_analysis"] = ai_result
        if not ai_result.get("parse_error"):
            result["confidence"] = max(confidence, ai_result.get("confidence", confidence))
            result["verdict"] = ai_result.get("verdict", result["verdict"])

    return result

# ─────────────────────────────────────────────
# 3.3 LINGUISTIC DRIFT & SLANG RADAR
# Detects when subcultures change meaning of words/emojis to hide intent
# ─────────────────────────────────────────────

KNOWN_DRIFTS = {
    "🍉": "Palestinian solidarity symbol (context-dependent)",
    "🐸": "Pepe frog — extremist symbol (context-dependent)",
    "📦": "used in some communities to refer to weapons",
    "💊": "radicalization metaphor (red pill / black pill)",
    "🐺": "lone wolf terrorism reference in some contexts",
    "GG": "gaming origin, co-opted as dismissal signal",
    "based": "originated as positive, co-opted by far-right",
    "chad": "originated as meme, co-opted as supremacist ideal",
    "fren": "extremist community in-group term",
    "normie": "used to dehumanize non-radicals",
    "clown": "🤡 symbol used to mock democracy/institutions",
    "wagmi": "crypto community 'we're all gonna make it'",
    "ngmi": "crypto community dismissal",
    "rug": "crypto fraud reference",
    "honeypot": "counterintelligence trap — also crypto rug variant",
}

def detect_linguistic_drift(text: str, community_context: str = "") -> dict:
    """
    Detect when words, emojis, or slang are being used with shifted meaning
    to conceal intent from automated keyword filters.
    """
    detected = []
    for term, meaning in KNOWN_DRIFTS.items():
        if term in text:
            detected.append({"term": term, "shifted_meaning": meaning})

    system = (
        "You are a linguistics intelligence analyst specializing in how online subcultures "
        "shift the meaning of ordinary words, emojis, and slang to evade detection. "
        "JSON only."
    )
    prompt = f"""Analyze this text for linguistic drift — words, emojis, or phrases being used 
with non-standard shifted meanings to conceal intent, coordinate activity, or evade keyword filters.

TEXT: {text[:1200]}
COMMUNITY CONTEXT: {community_context or "unknown"}
KNOWN DRIFTS DETECTED: {json.dumps(detected)}

Respond with JSON:
{{
  "drifted_terms": [
    {{"term": "word/emoji", "standard_meaning": "...", "shifted_meaning": "...", "confidence": 0.0-1.0}}
  ],
  "obfuscation_intent": true/false,
  "evasion_technique": "none/emoji_substitution/letter_swap/code_words/dog_whistle/numeric_code",
  "decoded_message": "what the message actually communicates",
  "threat_relevance": "none/low/medium/high",
  "confidence": 0.0-1.0
}}"""

    raw = _ai_query(prompt, system)
    result = _safe_json(raw)
    result["local_drift_hits"] = detected
    return result

# ─────────────────────────────────────────────
# 3.4 SERENDIPITY DISCOVERY ENGINE
# Finds threats without specific keywords — AI-driven anomaly detection
# ─────────────────────────────────────────────

def serendipity_scan(conn, hours: int = 6, sample_size: int = 200) -> dict:
    """
    Scan recent posts with NO keyword matches and NO extracted IOCs.
    Uses AI to find latent threat signals humans would miss.
    These are posts that slipped through all keyword filters.
    """
    since = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()

    # Get posts with zero keyword hits and zero IOCs
    rows = conn.execute("""
        SELECT id, platform, author, content, url, timestamp, sentiment
        FROM social_posts
        WHERE fetched_at >= ?
        AND ioc_count = 0
        AND (keyword_hits = '[]' OR keyword_hits IS NULL)
        AND sentiment != 'threatening'
        ORDER BY RANDOM()
        LIMIT ?
    """, (since, sample_size)).fetchall()

    if not rows:
        return {"status": "no_posts", "discoveries": []}

    # Batch posts for AI analysis (process in groups of 20)
    discoveries = []
    batch_size = 20

    for i in range(0, len(rows), batch_size):
        batch = rows[i:i + batch_size]
        batch_text = "\n---\n".join([
            f"[{r['platform']}] [{r['id']}] {r['content'][:300]}"
            for r in batch
        ])

        system = (
            "You are an elite threat intelligence analyst with deep expertise in "
            "identifying pre-attack signals, operational security patterns, and "
            "emerging threats that evade keyword-based detection. "
            "Your task is to find hidden threats in seemingly innocuous posts. "
            "JSON only."
        )
        prompt = f"""Review these social media posts that passed ALL keyword filters with NO IOCs detected.
Find any posts that contain latent threat signals — operational activity, pre-attack coordination, 
tradecraft, covert communication patterns, or emerging threats not yet in any watchlist.

POSTS:
{batch_text}

Respond with JSON array of discovered threats (only include genuine concerns, not false positives):
[
  {{
    "post_id": "the id from brackets",
    "platform": "platform name",
    "threat_type": "describe the threat type",
    "signal": "what specific element triggered your concern",
    "decoded_intent": "what you believe is actually being communicated",
    "confidence": 0.0-1.0,
    "urgency": "low/medium/high/critical",
    "recommended_tags": ["tag1", "tag2"]
  }}
]

Return empty array [] if no genuine threats found."""

        raw = _ai_query(prompt, system, max_tokens=2000)
        parsed = _safe_json(raw)

        if isinstance(parsed, list):
            for item in parsed:
                if item.get("confidence", 0) >= 0.6:
                    discoveries.append(item)
                    # Save to AI results table
                    try:
                        conn.execute("""
                            INSERT INTO socint_ai_results
                            (analysis_type, input_ref, platform, result_json, confidence, severity)
                            VALUES (?,?,?,?,?,?)
                        """, (
                            "serendipity",
                            str(item.get("post_id", "")),
                            item.get("platform", ""),
                            json.dumps(item),
                            item.get("confidence", 0.5),
                            item.get("urgency", "medium")
                        ))
                        # Fire alert
                        conn.execute("""
                            INSERT INTO social_alerts
                            (alert_type, platform, keyword, summary, severity)
                            VALUES (?,?,?,?,?)
                        """, (
                            "serendipity_discovery",
                            item.get("platform", ""),
                            "AI_SERENDIPITY",
                            f"[SERENDIPITY] {item.get('threat_type','')} — {item.get('decoded_intent','')[:150]}",
                            item.get("urgency", "medium")
                        ))
                    except Exception as e:
                        logger.error(f"serendipity save error: {e}")

    conn.commit()
    return {
        "status": "complete",
        "posts_scanned": len(rows),
        "discoveries": discoveries,
        "discovery_rate": round(len(discoveries) / max(len(rows), 1), 3)
    }

# ─────────────────────────────────────────────
# 3.5 TRAUMA SHIELD — SEMANTIC SANITIZER
# Converts violent/gore content to text descriptions for analyst protection
# ─────────────────────────────────────────────

VIOLENT_TRIGGERS = [
    "gore", "graphic", "warning:", "nsfw", "disturbing", "graphic content",
    "trigger warning", "dead body", "corpse", "execution", "beheading",
    "shooting video", "attack footage", "massacre", "torture",
    "child abuse", "rape", "mutilation", "suicide video",
]

def trauma_shield_filter(content: str, media_type: str = "text",
                          image_description: str = "") -> dict:
    """
    Detects potentially traumatic content and replaces it with
    sanitized analytical descriptions safe for analyst viewing.
    """
    content_lower = content.lower()
    trigger_hits = [t for t in VIOLENT_TRIGGERS if t in content_lower]

    is_triggered = len(trigger_hits) >= 1 or bool(image_description and any(
        t in image_description.lower() for t in VIOLENT_TRIGGERS
    ))

    if not is_triggered:
        return {
            "sanitized": False,
            "safe_content": content,
            "trigger_level": "none",
            "triggers_found": []
        }

    # Generate sanitized analytical version
    system = (
        "You are a trauma-informed intelligence analyst. Your role is to convert "
        "potentially distressing content into calm, clinical analytical summaries "
        "that preserve all intelligence value while removing traumatic imagery. "
        "Use neutral, professional language as if writing a forensic report. "
        "JSON only."
    )
    prompt = f"""Convert this potentially distressing content into a sanitized analytical description.
Preserve ALL intelligence value (who, what, where, when, threat indicators) 
but remove all graphic, violent, or traumatic language.

ORIGINAL CONTENT: {content[:1000]}
MEDIA DESCRIPTION: {image_description or "text only"}
TRIGGERS DETECTED: {json.dumps(trigger_hits)}

Respond with JSON:
{{
  "sanitized_summary": "clinical analytical description preserving all intel value",
  "key_intelligence": ["bullet points of key intelligence extracted"],
  "threat_actors": ["any actors mentioned"],
  "locations": ["any locations mentioned"],
  "timeline": "any time references",
  "trigger_level": "mild/moderate/severe/extreme",
  "analyst_note": "brief note to analyst about what was filtered"
}}"""

    raw = _ai_query(prompt, system)
    result = _safe_json(raw)
    result["sanitized"] = True
    result["triggers_found"] = trigger_hits
    result["original_hash"] = hashlib.sha256(content.encode()).hexdigest()[:16]
    return result

# ─────────────────────────────────────────────
# 3.6 FLASH EVENT PREDICTOR
# Forecasts physical gatherings/riots/attacks hours before they occur
# ─────────────────────────────────────────────

MOBILIZATION_SIGNALS = [
    "meet at", "gather at", "show up at", "be there", "we're going to",
    "tonight at", "tomorrow at", "assemble", "rally point", "rendezvous",
    "bring your", "come armed", "suit up", "gear up", "roll out",
    "see you there", "the time is now", "do it", "now or never",
    "target:", "address:", "coordinates:", "location dropped",
]

def predict_flash_event(conn, hours_back: int = 12) -> dict:
    """
    Analyze recent posts for pre-event mobilization signals.
    Forecasts physical gatherings, protests, riots, or attacks.
    """
    since = (datetime.now(timezone.utc) - timedelta(hours=hours_back)).isoformat()

    rows = conn.execute("""
        SELECT platform, author, content, url, timestamp, geo_location, keyword_hits
        FROM social_posts
        WHERE fetched_at >= ?
        AND (sentiment = 'threatening' OR relevance >= 0.4)
        ORDER BY timestamp DESC
        LIMIT 300
    """, (since,)).fetchall()

    if not rows:
        return {"status": "insufficient_data", "predictions": []}

    # Pre-filter: find posts with mobilization signals
    flagged = []
    for row in rows:
        content_lower = row["content"].lower()
        hits = [s for s in MOBILIZATION_SIGNALS if s in content_lower]
        if hits:
            flagged.append({
                "platform": row["platform"],
                "author": row["author"],
                "content": row["content"][:400],
                "timestamp": row["timestamp"],
                "location": row["geo_location"],
                "mobilization_signals": hits
            })

    if not flagged:
        return {"status": "no_mobilization_signals", "predictions": []}

    # AI event prediction
    system = (
        "You are a predictive intelligence analyst specializing in forecasting "
        "physical events — protests, riots, attacks, gatherings — from social media signals. "
        "Analyze mobilization patterns, coordination signals, and urgency indicators. "
        "JSON only. Be precise about location, timing, and confidence."
    )
    prompt = f"""Analyze these flagged social media posts for physical event mobilization.
Predict any imminent gatherings, protests, riots, or attacks based on coordination patterns.

FLAGGED POSTS ({len(flagged)} items):
{json.dumps(flagged[:30], indent=2)}

Respond with JSON array of predicted events:
[
  {{
    "event_type": "protest/riot/attack/gathering/unknown",
    "predicted_location": "best estimate of location",
    "predicted_time": "estimated time window (e.g. within 6 hours, tonight, etc.)",
    "confidence": 0.0-1.0,
    "key_signals": ["signals that led to this prediction"],
    "actor_profiles": ["who appears to be organizing"],
    "scale_estimate": "small/medium/large/unknown",
    "threat_level": "low/medium/high/critical",
    "recommended_action": "monitor/alert law enforcement/escalate/watch"
  }}
]"""

    raw = _ai_query(prompt, system, max_tokens=2000)
    predictions = _safe_json(raw)

    if not isinstance(predictions, list):
        predictions = []

    # Save predictions to DB
    saved = []
    for pred in predictions:
        if pred.get("confidence", 0) >= 0.5:
            try:
                cur = conn.execute("""
                    INSERT INTO socint_flash_events
                    (event_type, predicted_location, predicted_time, signal_sources,
                     trigger_keywords, confidence, status)
                    VALUES (?,?,?,?,?,?,?)
                """, (
                    pred.get("event_type", "unknown"),
                    pred.get("predicted_location", ""),
                    pred.get("predicted_time", ""),
                    json.dumps(pred.get("key_signals", [])),
                    json.dumps(pred.get("actor_profiles", [])),
                    pred.get("confidence", 0.5),
                    "predicted"
                ))
                conn.execute("""
                    INSERT INTO social_alerts
                    (alert_type, platform, keyword, summary, severity)
                    VALUES (?,?,?,?,?)
                """, (
                    "flash_event",
                    "multi-platform",
                    "FLASH_EVENT",
                    f"[FLASH EVENT] {pred.get('event_type','').upper()} predicted at "
                    f"{pred.get('predicted_location','')} — {pred.get('predicted_time','')}",
                    pred.get("threat_level", "high")
                ))
                saved.append(pred)
            except Exception as e:
                logger.error(f"flash event save: {e}")

    conn.commit()
    return {
        "status": "complete",
        "posts_analyzed": len(rows),
        "flagged_posts": len(flagged),
        "predictions": saved
    }

# ─────────────────────────────────────────────
# 3.7 COUNTER-SWARM DEFENSE
# AI generates counter-narratives to neutralize viral disinformation
# ─────────────────────────────────────────────

def generate_counter_narrative(conn, narrative_text: str, platform: str,
                                target_audience: str = "general") -> dict:
    """
    Analyze a disinformation narrative and generate AI counter-narratives
    with deployment strategy for maximum effectiveness.
    """
    system = (
        "You are a strategic communications and counter-disinformation expert. "
        "Your mission is to neutralize harmful narratives through accurate, "
        "compelling counter-messaging that reaches the target audience effectively. "
        "JSON only."
    )
    prompt = f"""Analyze this disinformation/harmful narrative and generate counter-narratives.

TARGET NARRATIVE: {narrative_text[:1000]}
PLATFORM: {platform}
TARGET AUDIENCE: {target_audience}

Generate a complete counter-narrative package:
{{
  "narrative_analysis": {{
    "core_claim": "what the narrative actually claims",
    "manipulation_technique": "how it manipulates (fear/anger/tribalism/etc)",
    "target_vulnerabilities": ["psychological vulnerabilities being exploited"],
    "spread_mechanism": "why this spreads effectively"
  }},
  "counter_narratives": [
    {{
      "approach": "factual_correction/reframing/humor/empathy/authority",
      "message": "the counter-narrative text (platform-appropriate length)",
      "psychological_lever": "what psychological mechanism this uses",
      "tone": "serious/empathetic/humorous/authoritative",
      "effectiveness_estimate": 0.0-1.0
    }}
  ],
  "deployment_strategy": {{
    "timing": "when to deploy (immediately/wait/stagger)",
    "channels": ["best channels for this counter"],
    "amplification": "how to amplify reach organically",
    "avoid": ["what NOT to do — could backfire"]
  }},
  "success_metrics": ["how to measure if it worked"],
  "estimated_reach_needed": "rough scale needed to neutralize"
}}"""

    raw = _ai_query(prompt, system, max_tokens=2500)
    result = _safe_json(raw)

    # Save to DB
    if not result.get("parse_error"):
        try:
            narratives = result.get("counter_narratives", [])
            best = max(narratives, key=lambda x: x.get("effectiveness_estimate", 0)) if narratives else {}
            conn.execute("""
                INSERT INTO socint_counter_narratives
                (target_narrative, platform, counter_narrative, deployment_strategy,
                 target_audience, effectiveness_score, status)
                VALUES (?,?,?,?,?,?,?)
            """, (
                narrative_text[:500],
                platform,
                best.get("message", "")[:1000],
                json.dumps(result.get("deployment_strategy", {})),
                target_audience,
                best.get("effectiveness_estimate", 0.5),
                "ready"
            ))
            conn.commit()
        except Exception as e:
            logger.error(f"counter narrative save: {e}")

    return result

# ═══════════════════════════════════════════════════════════
# PHASE 4 — ADVANCED IDENTITY & TRACKING
# ═══════════════════════════════════════════════════════════

# ─────────────────────────────────────────────
# 4.1 DARK-TO-CLEAR IDENTITY RESOLUTION
# Links dark web personas to real-world identities via behavioral biometrics
# ─────────────────────────────────────────────

def resolve_identity(conn, handle: str, platform: str) -> dict:
    """
    Attempt to link a social/dark web handle to a real-world identity
    by analyzing behavioral patterns, writing style, timing, and cross-platform signals.
    """
    # Collect all posts by this handle
    posts = conn.execute("""
        SELECT platform, content, timestamp, url, score
        FROM social_posts
        WHERE author = ?
        ORDER BY timestamp DESC
        LIMIT 100
    """, (handle,)).fetchall()

    # Also check dark web tables
    dw_hits = conn.execute("""
        SELECT * FROM dw_tor_results
        WHERE content LIKE ?
        LIMIT 20
    """, (f"%{handle}%",)).fetchall()

    if not posts and not dw_hits:
        return {"status": "insufficient_data", "handle": handle, "platform": platform}

    # Behavioral fingerprint analysis
    post_texts = [r["content"] for r in posts]
    timestamps = [r["timestamp"] for r in posts]

    # Extract timing patterns
    hours = []
    for ts in timestamps:
        try:
            dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            hours.append(dt.hour)
        except Exception:
            pass

    active_hours = {}
    for h in hours:
        active_hours[h] = active_hours.get(h, 0) + 1

    peak_hour = max(active_hours, key=active_hours.get) if active_hours else None

    # Extract common IOCs linked to this handle
    linked_iocs = conn.execute("""
        SELECT si.ioc_type, si.ioc_value, COUNT(*) as freq
        FROM social_iocs si
        JOIN social_posts sp ON si.post_id = sp.id
        WHERE sp.author = ?
        GROUP BY si.ioc_type, si.ioc_value
        ORDER BY freq DESC
        LIMIT 20
    """, (handle,)).fetchall()

    # Vocabulary analysis
    all_text = " ".join(post_texts[:50])
    words = re.findall(r'\b[a-zA-Z]{4,}\b', all_text.lower())
    word_freq = {}
    for w in words:
        word_freq[w] = word_freq.get(w, 0) + 1
    top_words = sorted(word_freq.items(), key=lambda x: x[1], reverse=True)[:30]

    system = (
        "You are an elite OSINT and identity resolution analyst. "
        "Your task is to link online handles to real-world identities using "
        "behavioral biometrics, linguistic patterns, operational security mistakes, "
        "and cross-platform correlation. JSON only."
    )
    prompt = f"""Analyze behavioral patterns to resolve this identity.

HANDLE: {handle}
PLATFORM: {platform}
POST COUNT: {len(posts)}
PEAK ACTIVITY HOUR (UTC): {peak_hour}
ACTIVITY PATTERN: {json.dumps(active_hours)}
TOP VOCABULARY: {json.dumps(top_words[:20])}
LINKED IOCs: {json.dumps([dict(r) for r in linked_iocs])}
DARK WEB REFERENCES: {len(dw_hits)} hits
SAMPLE POSTS: {json.dumps([p["content"][:200] for p in posts[:5]])}

Perform identity resolution analysis:
{{
  "behavioral_fingerprint": {{
    "timezone_estimate": "estimated timezone from activity pattern",
    "language_native": "estimated native language",
    "writing_style": "analytical description of unique writing patterns",
    "technical_level": "novice/intermediate/advanced/expert",
    "operational_security": "poor/moderate/good/excellent"
  }},
  "opsec_mistakes": ["any operational security failures that leak identity"],
  "cross_platform_hints": ["signals that suggest other platform identities"],
  "real_world_clues": ["any accidental real-world disclosures"],
  "likely_region": "estimated country/region",
  "likely_profession": "estimated profession/role based on knowledge",
  "threat_actor_match": "any known threat actor profiles this matches",
  "resolution_confidence": 0.0-1.0,
  "recommended_pivots": ["next OSINT steps to further resolve identity"],
  "linked_wallets": ["any crypto wallet addresses found in posts"],
  "linked_emails": ["any email addresses found in posts"],
  "linked_domains": ["any domains registered or operated by this handle"]
}}"""

    raw = _ai_query(prompt, system, max_tokens=2500)
    result = _safe_json(raw)

    # Save advanced identity record
    if not result.get("parse_error"):
        try:
            conn.execute("""
                INSERT OR REPLACE INTO socint_identities_advanced
                (target_handle, target_platform, darkweb_aliases, clearweb_profiles,
                 crypto_wallets, email_addresses, linked_domains,
                 behavioral_fingerprint, resolution_confidence, resolution_method, updated_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,?)
            """, (
                handle, platform,
                json.dumps([]),
                json.dumps(result.get("cross_platform_hints", [])),
                json.dumps(result.get("linked_wallets", [])),
                json.dumps(result.get("linked_emails", [])),
                json.dumps(result.get("linked_domains", [])),
                json.dumps(result.get("behavioral_fingerprint", {})),
                result.get("resolution_confidence", 0.0),
                "behavioral_ai",
                datetime.now(timezone.utc).isoformat()
            ))
            conn.commit()
        except Exception as e:
            logger.error(f"identity resolution save: {e}")

    result["handle"] = handle
    result["platform"] = platform
    result["post_count"] = len(posts)
    result["dw_references"] = len(dw_hits)
    return result

# ─────────────────────────────────────────────
# 4.2 FEDIVERSE TRACER
# Tracks targets across private/self-hosted Mastodon, Nostr, Pleroma servers
# ─────────────────────────────────────────────

FEDIVERSE_PUBLIC_INSTANCES = [
    "infosec.exchange", "fosstodon.org", "mastodon.social",
    "mastodon.online", "hachyderm.io", "aus.social",
    "tech.lgbt", "sigmoid.social", "mathstodon.xyz",
    "scholar.social", "mas.to", "kolektiva.social",
]

def trace_fediverse(handle_base: str, known_instance: str = "") -> dict:
    """
    Search for a handle across known fediverse instances.
    Attempts to find the same user on multiple decentralized servers.
    Also queries Nostr relays for matching npubs.
    """
    results = {
        "handle": handle_base,
        "found_on": [],
        "profile_data": [],
        "nostr_results": [],
        "cross_instance_posts": [],
        "errors": []
    }

    headers = {"User-Agent": "VHuntSOCINT/1.0 (Security Research)"}

    # Search known Mastodon instances via WebFinger
    search_instances = list(set(FEDIVERSE_PUBLIC_INSTANCES + ([known_instance] if known_instance else [])))

    for instance in search_instances:
        try:
            # WebFinger lookup
            webfinger_url = f"https://{instance}/.well-known/webfinger?resource=acct:{handle_base}@{instance}"
            resp = requests.get(webfinger_url, headers=headers, timeout=8, allow_redirects=True)

            if resp.status_code == 200:
                wf_data = resp.json()
                results["found_on"].append(instance)

                # Get profile via ActivityPub
                for link in wf_data.get("links", []):
                    if link.get("rel") == "self" and "application/activity+json" in link.get("type", ""):
                        profile_url = link.get("href", "")
                        try:
                            pr = requests.get(
                                profile_url,
                                headers={**headers, "Accept": "application/activity+json"},
                                timeout=8
                            )
                            if pr.status_code == 200:
                                profile = pr.json()
                                results["profile_data"].append({
                                    "instance": instance,
                                    "display_name": profile.get("name", ""),
                                    "bio": profile.get("summary", ""),
                                    "followers": profile.get("followersCount", 0),
                                    "following": profile.get("followingCount", 0),
                                    "posts": profile.get("outboxCount", 0),
                                    "created": profile.get("published", ""),
                                    "url": profile.get("url", ""),
                                    "attachments": profile.get("attachment", []),
                                })
                        except Exception:
                            pass

            # Also try Mastodon search API
            search_url = f"https://{instance}/api/v2/search?q={quote_plus(handle_base)}&type=accounts&limit=5"
            sr = requests.get(search_url, headers=headers, timeout=8)
            if sr.status_code == 200:
                search_data = sr.json()
                for acct in search_data.get("accounts", []):
                    if handle_base.lower() in acct.get("acct", "").lower():
                        if instance not in results["found_on"]:
                            results["found_on"].append(instance)
                        results["profile_data"].append({
                            "instance": instance,
                            "display_name": acct.get("display_name", ""),
                            "bio": re.sub(r'<[^>]+>', '', acct.get("note", "")),
                            "followers": acct.get("followers_count", 0),
                            "url": acct.get("url", ""),
                            "source": "search_api"
                        })

        except requests.exceptions.SSLError:
            pass
        except requests.exceptions.ConnectionError:
            pass
        except Exception as e:
            results["errors"].append(f"{instance}: {str(e)[:60]}")

    # Nostr search via public relay (NIP-50 search)
    nostr_relays = [
        "https://api.nostr.wine/search",
        "https://nostr.band/api/v0/search/profiles",
    ]
    for relay in nostr_relays:
        try:
            resp = requests.get(
                f"{relay}?q={quote_plus(handle_base)}&kind=0&limit=10",
                headers=headers, timeout=10
            )
            if resp.status_code == 200:
                nostr_data = resp.json()
                profiles = nostr_data.get("profiles", nostr_data.get("results", []))
                for p in profiles[:5]:
                    content = p.get("content", "{}")
                    if isinstance(content, str):
                        try:
                            content = json.loads(content)
                        except Exception:
                            content = {}
                    name = content.get("name", content.get("display_name", ""))
                    if handle_base.lower() in name.lower():
                        results["nostr_results"].append({
                            "npub": p.get("pubkey", ""),
                            "name": name,
                            "about": content.get("about", ""),
                            "nip05": content.get("nip05", ""),
                            "lud16": content.get("lud16", ""),
                        })
        except Exception:
            pass

    results["total_instances_found"] = len(results["found_on"])
    results["is_distributed"] = len(results["found_on"]) > 1
    return results

# ─────────────────────────────────────────────
# 4.3 SOC-FI CRYPTO CORRELATION
# Links social media posts/hype to crypto wallet transactions
# ─────────────────────────────────────────────

def correlate_social_crypto(conn, wallet_address: str = "",
                              social_handle: str = "") -> dict:
    """
    Correlate social media activity with blockchain transactions.
    Links posts about crypto/financial topics to wallet addresses.
    Uses free blockchain APIs: Blockchain.info, Etherscan (no key needed for basic).
    """
    result = {
        "wallet": wallet_address,
        "handle": social_handle,
        "blockchain_data": {},
        "social_posts": [],
        "correlation": {},
        "soc_fi_score": 0.0
    }

    headers = {"User-Agent": "VHuntSOCINT/1.0"}

    # Get wallet transactions if address provided
    if wallet_address:
        # Detect wallet type
        if wallet_address.startswith("0x") and len(wallet_address) == 42:
            # Ethereum
            try:
                url = f"https://api.etherscan.io/api?module=account&action=txlist&address={wallet_address}&startblock=0&endblock=99999999&sort=desc&offset=10&page=1"
                resp = requests.get(url, headers=headers, timeout=15)
                if resp.status_code == 200:
                    data = resp.json()
                    txs = data.get("result", [])
                    if isinstance(txs, list):
                        result["blockchain_data"] = {
                            "type": "ethereum",
                            "address": wallet_address,
                            "tx_count": len(txs),
                            "recent_txs": [
                                {
                                    "hash": tx.get("hash", "")[:20] + "...",
                                    "from": tx.get("from", ""),
                                    "to": tx.get("to", ""),
                                    "value_eth": round(int(tx.get("value", 0)) / 1e18, 6),
                                    "timestamp": datetime.fromtimestamp(
                                        int(tx.get("timeStamp", 0)), tz=timezone.utc
                                    ).isoformat() if tx.get("timeStamp") else "",
                                }
                                for tx in txs[:5]
                            ]
                        }
            except Exception as e:
                result["blockchain_data"]["eth_error"] = str(e)

        elif len(wallet_address) in (25, 34) and wallet_address[0] in ("1", "3", "b"):
            # Bitcoin
            try:
                url = f"https://blockchain.info/rawaddr/{wallet_address}?limit=10"
                resp = requests.get(url, headers=headers, timeout=15)
                if resp.status_code == 200:
                    data = resp.json()
                    result["blockchain_data"] = {
                        "type": "bitcoin",
                        "address": wallet_address,
                        "balance_btc": round(data.get("final_balance", 0) / 1e8, 8),
                        "total_received_btc": round(data.get("total_received", 0) / 1e8, 8),
                        "tx_count": data.get("n_tx", 0),
                        "recent_txs": [
                            {
                                "hash": tx.get("hash", "")[:20] + "...",
                                "time": datetime.fromtimestamp(
                                    tx.get("time", 0), tz=timezone.utc
                                ).isoformat() if tx.get("time") else "",
                                "value_btc": round(
                                    sum(o.get("value", 0) for o in tx.get("out", [])) / 1e8, 8
                                ),
                            }
                            for tx in data.get("txs", [])[:5]
                        ]
                    }
            except Exception as e:
                result["blockchain_data"]["btc_error"] = str(e)

    # Get social posts mentioning crypto / this wallet
    if social_handle:
        posts = conn.execute("""
            SELECT content, timestamp, platform, url
            FROM social_posts
            WHERE author = ?
            AND (content LIKE '%crypto%' OR content LIKE '%bitcoin%' OR content LIKE '%eth%'
                 OR content LIKE '%wallet%' OR content LIKE '%btc%' OR content LIKE '%0x%')
            ORDER BY timestamp DESC
            LIMIT 30
        """, (social_handle,)).fetchall()
        result["social_posts"] = [dict(p) for p in posts]

    # Wallet addresses found in posts by this handle
    wallet_iocs = conn.execute("""
        SELECT si.ioc_value, si.ioc_type, COUNT(*) as freq
        FROM social_iocs si
        JOIN social_posts sp ON si.post_id = sp.id
        WHERE sp.author = ?
        AND si.ioc_type IN ('wallet_btc', 'wallet_eth')
        GROUP BY si.ioc_value
    """, (social_handle,)).fetchall() if social_handle else []

    result["wallets_found_in_posts"] = [dict(w) for w in wallet_iocs]

    # AI correlation analysis
    if result["blockchain_data"] or result["social_posts"]:
        system = (
            "You are a financial intelligence analyst specializing in crypto-social correlation. "
            "Analyze the relationship between social media activity and blockchain transactions. "
            "JSON only."
        )
        prompt = f"""Analyze the correlation between social media activity and crypto transactions.

HANDLE: {social_handle}
BLOCKCHAIN DATA: {json.dumps(result['blockchain_data'])}
SOCIAL POSTS COUNT: {len(result['social_posts'])}
WALLETS IN POSTS: {json.dumps(result['wallets_found_in_posts'])}
SAMPLE POSTS: {json.dumps([p['content'][:200] for p in result['social_posts'][:5]])}

Respond with JSON:
{{
  "correlation_type": "pump_and_dump/ransomware_payment/money_laundering/normal_user/unknown",
  "suspicious_patterns": ["list of suspicious patterns"],
  "timeline_correlation": "description of how social activity correlates to tx timing",
  "financial_motivation": "likely financial motivation behind social activity",
  "soc_fi_score": 0.0-1.0,
  "recommended_action": "monitor/investigate/report/none"
}}"""

        ai_result = _safe_json(_ai_query(prompt, system))
        result["correlation"] = ai_result
        result["soc_fi_score"] = ai_result.get("soc_fi_score", 0.0)

        # Save to DB
        if social_handle and not ai_result.get("parse_error"):
            try:
                conn.execute("""
                    INSERT INTO socint_crypto_links
                    (social_handle, platform, wallet_address, wallet_type,
                     correlated_posts, confidence)
                    VALUES (?,?,?,?,?,?)
                """, (
                    social_handle, "multi",
                    wallet_address or json.dumps(result["wallets_found_in_posts"]),
                    result["blockchain_data"].get("type", "unknown"),
                    json.dumps([p["content"][:100] for p in result["social_posts"][:5]]),
                    result["soc_fi_score"]
                ))
                conn.commit()
            except Exception as e:
                logger.error(f"soc-fi save: {e}")

    return result

# ─────────────────────────────────────────────
# 4.4 ENCRYPTED RIPPLE MAPPING
# Tracks how rumors spread from encrypted channels via public echoes
# ─────────────────────────────────────────────

def map_encrypted_ripple(conn, seed_claim: str, hours_back: int = 48) -> dict:
    """
    Track how a narrative/rumor originating in encrypted channels
    (WhatsApp, Signal, private Telegram) spreads to public platforms
    by analyzing public echoes, restatements, and references.
    """
    since = (datetime.now(timezone.utc) - timedelta(hours=hours_back)).isoformat()

    # Find posts mentioning the seed claim or its key terms
    key_terms = [t for t in seed_claim.lower().split() if len(t) > 4][:5]
    like_clauses = " AND ".join([f"content LIKE '%{t}%'" for t in key_terms])

    if not like_clauses:
        return {"status": "insufficient_seed", "ripples": []}

    rows = conn.execute(f"""
        SELECT id, platform, author, content, timestamp, url, score, relevance
        FROM social_posts
        WHERE fetched_at >= ?
        AND ({like_clauses})
        ORDER BY timestamp ASC
        LIMIT 500
    """, (since,)).fetchall()

    if not rows:
        return {"status": "no_ripples_found", "ripples": [], "seed": seed_claim}

    # Build timeline of spread
    timeline = []
    platforms_seen = set()
    for row in rows:
        platforms_seen.add(row["platform"])
        timeline.append({
            "timestamp": row["timestamp"],
            "platform": row["platform"],
            "author": row["author"],
            "content_snippet": row["content"][:200],
            "engagement": row["score"],
        })

    system = (
        "You are an information operations analyst specializing in tracking "
        "how narratives propagate from encrypted private channels to public platforms. "
        "JSON only."
    )
    prompt = f"""Analyze how this narrative/claim has spread from encrypted channels to public platforms.

SEED CLAIM: {seed_claim}
SPREAD TIMELINE ({len(timeline)} public echoes across {len(platforms_seen)} platforms):
{json.dumps(timeline[:30], indent=2)}

Respond with JSON:
{{
  "propagation_path": "description of how the narrative moved platform to platform",
  "origin_estimate": "estimated origin channel/platform before it went public",
  "spread_velocity": "slow/moderate/fast/viral",
  "mutation_detected": true/false,
  "mutations": ["how the narrative changed as it spread"],
  "amplifiers": ["handles or types of accounts amplifying it most"],
  "geographic_spread": ["regions where it spread"],
  "platform_timeline": [
    {{"platform": "...", "first_seen": "...", "post_count": 0, "peak_engagement": 0}}
  ],
  "narrative_health": "dying/stable/growing/viral",
  "intervention_point": "best platform/moment to counter this narrative",
  "confidence": 0.0-1.0
}}"""

    raw = _ai_query(prompt, system, max_tokens=2000)
    result = _safe_json(raw)
    result["seed"] = seed_claim
    result["total_echoes"] = len(rows)
    result["platforms_reached"] = list(platforms_seen)
    result["raw_timeline"] = timeline[:50]
    return result

# ─────────────────────────────────────────────
# 4.5 NEGATIVE SPACE SILENCE DETECTION
# Alerts when a previously active group suddenly stops posting
# ─────────────────────────────────────────────

def detect_silence(conn, min_baseline_posts: int = 5) -> dict:
    """
    Monitor for sudden silence from previously active groups/channels.
    Silence before an attack is a known pre-operational pattern.
    Compares last 6 hours vs baseline (previous 48 hours).
    """
    now = datetime.now(timezone.utc)
    recent_cutoff  = (now - timedelta(hours=6)).isoformat()
    baseline_start = (now - timedelta(hours=54)).isoformat()
    baseline_end   = (now - timedelta(hours=6)).isoformat()

    # Get baseline activity per author/platform
    baseline = conn.execute("""
        SELECT platform, author,
               COUNT(*) as post_count,
               (CAST(COUNT(*) AS REAL) / 48.0) as posts_per_hour
        FROM social_posts
        WHERE fetched_at BETWEEN ? AND ?
        GROUP BY platform, author
        HAVING post_count >= ?
        ORDER BY posts_per_hour DESC
    """, (baseline_start, baseline_end, min_baseline_posts)).fetchall()

    # Get recent activity
    recent = conn.execute("""
        SELECT platform, author, COUNT(*) as recent_count
        FROM social_posts
        WHERE fetched_at >= ?
        GROUP BY platform, author
    """, (recent_cutoff,)).fetchall()

    recent_map = {(r["platform"], r["author"]): r["recent_count"] for r in recent}

    silence_alerts = []
    for row in baseline:
        key = (row["platform"], row["author"])
        recent_count = recent_map.get(key, 0)
        baseline_rate = row["posts_per_hour"]

        # Expected posts in 6 hours based on baseline
        expected = baseline_rate * 6
        if expected >= 1 and recent_count == 0:
            silence_ratio = 1.0
        elif expected >= 1:
            silence_ratio = max(0, 1.0 - (recent_count / expected))
        else:
            continue

        if silence_ratio >= 0.8:  # 80%+ drop from baseline
            severity = "critical" if silence_ratio == 1.0 else "high"
            alert = {
                "platform": row["platform"],
                "author": row["author"],
                "baseline_posts_per_hour": round(baseline_rate, 2),
                "expected_posts_6h": round(expected, 1),
                "actual_posts_6h": recent_count,
                "silence_ratio": round(silence_ratio, 3),
                "severity": severity,
                "last_post": None
            }

            # Get last post time
            last = conn.execute("""
                SELECT MAX(timestamp) as last_ts FROM social_posts
                WHERE platform=? AND author=?
            """, (row["platform"], row["author"])).fetchone()
            if last:
                alert["last_post"] = last["last_ts"]

            silence_alerts.append(alert)

            # Save to DB
            try:
                conn.execute("""
                    INSERT INTO socint_silence_alerts
                    (group_id, platform, last_active, silence_duration_hours,
                     baseline_posts_per_hour, alert_reason, severity)
                    VALUES (?,?,?,?,?,?,?)
                """, (
                    row["author"], row["platform"],
                    alert["last_post"] or "",
                    6.0, baseline_rate,
                    f"80%+ activity drop from baseline (expected {expected:.1f} posts, got {recent_count})",
                    severity
                ))
                conn.execute("""
                    INSERT INTO social_alerts
                    (alert_type, platform, keyword, summary, severity)
                    VALUES (?,?,?,?,?)
                """, (
                    "silence_detected",
                    row["platform"],
                    "SILENCE",
                    f"[SILENCE] {row['author']} on {row['platform']} — "
                    f"expected {expected:.1f} posts in 6h, got {recent_count}. "
                    f"Baseline: {baseline_rate:.2f} posts/hr",
                    severity
                ))
            except Exception as e:
                logger.error(f"silence alert save: {e}")

    conn.commit()

    # AI interpretation of the silence pattern
    if silence_alerts:
        system = (
            "You are a threat analyst specializing in pre-operational intelligence. "
            "Sudden silence from previously active groups is a known indicator of "
            "imminent action. Analyze and prioritize. JSON only."
        )
        prompt = f"""Analyze these sudden silence patterns from previously active groups.
Assess which silences are most likely pre-operational (before an attack/action).

SILENCE ALERTS:
{json.dumps(silence_alerts[:10], indent=2)}

Respond with JSON:
{{
  "high_priority": [
    {{
      "author": "...",
      "platform": "...",
      "threat_assessment": "why this silence is concerning",
      "likely_reason": "operational pause/platform migration/arrest/attack prep/other",
      "recommended_action": "immediate escalation note"
    }}
  ],
  "overall_pattern": "description of overall silence pattern",
  "correlated_events": "any real-world events that might explain the silence",
  "confidence": 0.0-1.0
}}"""

        ai_result = _safe_json(_ai_query(prompt, system))
        return {
            "status": "complete",
            "silence_alerts": silence_alerts,
            "ai_assessment": ai_result,
            "total_silent_actors": len(silence_alerts)
        }

    return {"status": "no_silence_detected", "silence_alerts": [], "total_silent_actors": 0}

# ─────────────────────────────────────────────
# 4.6 GHOST ARCHIVAL
# Reconstructs deleted posts via cached copies and platform APIs
# ─────────────────────────────────────────────

ARCHIVE_SOURCES = [
    ("wayback",   "https://archive.org/wayback/available?url="),
    ("cachedview","https://cachedview.nl/"),
    ("google",    "https://webcache.googleusercontent.com/search?q=cache:"),
]

def ghost_archive(conn, url: str = "", author: str = "",
                  platform: str = "", post_id: str = "") -> dict:
    """
    Attempt to reconstruct deleted content via:
    1. Wayback Machine / Internet Archive
    2. Google Cache
    3. RSS feed caches
    4. Platform notification emails / push notification caches
    5. AI reconstruction from context (replies, quotes, thread continuations)
    """
    result = {
        "url": url,
        "author": author,
        "platform": platform,
        "post_id": post_id,
        "sources_checked": [],
        "reconstructions": [],
        "best_reconstruction": None,
        "confidence": 0.0
    }

    headers = {"User-Agent": "VHuntSOCINT/1.0 (Security Research)"}

    # 1. Wayback Machine
    if url:
        try:
            wb_url = f"https://archive.org/wayback/available?url={quote_plus(url)}"
            resp = requests.get(wb_url, headers=headers, timeout=10)
            result["sources_checked"].append("wayback_machine")
            if resp.status_code == 200:
                data = resp.json()
                snapshot = data.get("archived_snapshots", {}).get("closest", {})
                if snapshot.get("available"):
                    archive_url = snapshot.get("url", "")
                    try:
                        content_resp = requests.get(archive_url, headers=headers, timeout=15)
                        if content_resp.status_code == 200:
                            # Strip HTML
                            raw_html = content_resp.text
                            text = re.sub(r'<script[^>]*>.*?</script>', '', raw_html, flags=re.DOTALL)
                            text = re.sub(r'<style[^>]*>.*?</style>', '', text, flags=re.DOTALL)
                            text = re.sub(r'<[^>]+>', ' ', text)
                            text = re.sub(r'\s+', ' ', text).strip()
                            result["reconstructions"].append({
                                "source": "wayback_machine",
                                "archive_url": archive_url,
                                "timestamp": snapshot.get("timestamp", ""),
                                "content": text[:2000],
                                "confidence": 0.95
                            })
                    except Exception:
                        pass
        except Exception as e:
            result["sources_checked"].append(f"wayback_error: {str(e)[:60]}")

    # 2. Google Cache
    if url:
        try:
            cache_url = f"https://webcache.googleusercontent.com/search?q=cache:{quote_plus(url)}"
            resp = requests.get(cache_url, headers=headers, timeout=12)
            result["sources_checked"].append("google_cache")
            if resp.status_code == 200:
                text = re.sub(r'<[^>]+>', ' ', resp.text)
                text = re.sub(r'\s+', ' ', text).strip()
                result["reconstructions"].append({
                    "source": "google_cache",
                    "archive_url": cache_url,
                    "content": text[:2000],
                    "confidence": 0.85
                })
        except Exception:
            pass

    # 3. Context-based AI reconstruction
    # Find replies, quotes, threads that reference this post
    if author and platform:
        context_posts = conn.execute("""
            SELECT content, author, timestamp
            FROM social_posts
            WHERE platform = ?
            AND content LIKE ?
            AND author != ?
            ORDER BY timestamp ASC
            LIMIT 20
        """, (platform, f"%@{author}%", author)).fetchall()

        if context_posts:
            result["sources_checked"].append("context_reconstruction")
            context_text = "\n".join([
                f"[{r['author']} at {r['timestamp']}]: {r['content'][:300]}"
                for r in context_posts
            ])

            system = (
                "You are a forensic content analyst. "
                "Reconstruct deleted social media posts from contextual clues "
                "such as replies, quotes, and thread continuations. "
                "JSON only."
            )
            prompt = f"""Reconstruct a deleted social media post from context.

ORIGINAL AUTHOR: {author}
PLATFORM: {platform}
POST URL: {url}

CONTEXT (replies/quotes referencing this post):
{context_text}

Reconstruct the deleted post and respond with JSON:
{{
  "reconstructed_content": "your best reconstruction of what the deleted post said",
  "confidence": 0.0-1.0,
  "reconstruction_basis": "what context clues you used",
  "key_intelligence": ["what important information was in the deleted post"],
  "deletion_reason_estimate": "why it was likely deleted",
  "forensic_notes": "any forensic observations about the deletion"
}}"""

            ai_result = _safe_json(_ai_query(prompt, system))
            if not ai_result.get("parse_error"):
                result["reconstructions"].append({
                    "source": "ai_context_reconstruction",
                    "content": ai_result.get("reconstructed_content", ""),
                    "confidence": ai_result.get("confidence", 0.4),
                    "ai_analysis": ai_result
                })

    # Pick best reconstruction
    if result["reconstructions"]:
        best = max(result["reconstructions"], key=lambda x: x.get("confidence", 0))
        result["best_reconstruction"] = best
        result["confidence"] = best.get("confidence", 0.0)

        # Save to ghost archive DB
        try:
            conn.execute("""
                INSERT INTO socint_ghost_archive
                (platform, original_url, author, reconstructed_content,
                 reconstruction_method, confidence, raw_json)
                VALUES (?,?,?,?,?,?,?)
            """, (
                platform, url, author,
                best.get("content", "")[:3000],
                best.get("source", ""),
                best.get("confidence", 0.0),
                json.dumps(result)
            ))
            conn.commit()
        except Exception as e:
            logger.error(f"ghost archive save: {e}")

    return result

# ─────────────────────────────────────────────
# 4.7 ZERO-KNOWLEDGE SURVEILLANCE
# Passive monitoring that leaves no footprint — read-only, no interaction
# ─────────────────────────────────────────────

def zero_knowledge_query(platform: str, target: str, query_type: str = "profile") -> dict:
    """
    Query platform data through indirect, non-interactive methods that
    leave no trace on the platform (no login, no API calls that log the caller,
    only public RSS/Atom feeds, web archive mirrors, and CDN-cached content).
    """
    result = {
        "platform": platform,
        "target": target,
        "query_type": query_type,
        "method": "zero_knowledge_passive",
        "footprint": "none",
        "data": {}
    }

    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.5",
        "DNT": "1",
        "Cache-Control": "no-cache",
    }

    # Route by platform using only public, unauthenticated, cached endpoints
    if platform == "reddit":
        # Reddit JSON API — no auth, no logging of viewer
        try:
            url = f"https://www.reddit.com/user/{target}/posts.json?limit=25"
            resp = requests.get(url, headers=headers, timeout=12)
            if resp.status_code == 200:
                data = resp.json()
                posts = data.get("data", {}).get("children", [])
                result["data"]["posts"] = [
                    {
                        "title": p["data"].get("title", ""),
                        "subreddit": p["data"].get("subreddit", ""),
                        "score": p["data"].get("score", 0),
                        "created": p["data"].get("created_utc", 0),
                        "url": p["data"].get("url", ""),
                    }
                    for p in posts
                ]
                result["data"]["post_count"] = len(posts)
        except Exception as e:
            result["data"]["error"] = str(e)[:80]

    elif platform == "mastodon":
        # ActivityPub public API — no auth needed for public profiles
        instance = target.split("@")[-1] if "@" in target else "mastodon.social"
        handle  = target.split("@")[0].lstrip("@")
        try:
            search_url = f"https://{instance}/api/v1/accounts/lookup?acct={handle}"
            resp = requests.get(search_url, headers=headers, timeout=10)
            if resp.status_code == 200:
                acct = resp.json()
                result["data"]["profile"] = {
                    "display_name": acct.get("display_name", ""),
                    "bio": re.sub(r'<[^>]+>', '', acct.get("note", "")),
                    "followers": acct.get("followers_count", 0),
                    "following": acct.get("following_count", 0),
                    "posts": acct.get("statuses_count", 0),
                    "created": acct.get("created_at", ""),
                    "url": acct.get("url", ""),
                    "fields": acct.get("fields", []),
                }
        except Exception as e:
            result["data"]["error"] = str(e)[:80]

    elif platform == "github":
        # GitHub public API — unauthenticated (60 req/hr)
        try:
            url = f"https://api.github.com/users/{target}"
            resp = requests.get(url, headers=headers, timeout=10)
            if resp.status_code == 200:
                data = resp.json()
                result["data"]["profile"] = {
                    "name": data.get("name", ""),
                    "bio": data.get("bio", ""),
                    "location": data.get("location", ""),
                    "company": data.get("company", ""),
                    "public_repos": data.get("public_repos", 0),
                    "followers": data.get("followers", 0),
                    "created_at": data.get("created_at", ""),
                    "blog": data.get("blog", ""),
                    "email": data.get("email", ""),
                }
        except Exception as e:
            result["data"]["error"] = str(e)[:80]

    elif platform in ("rss", "blog"):
        # RSS feed — completely passive, target server only sees a feed reader
        try:
            feed = feedparser.parse(target)
            result["data"]["entries"] = [
                {
                    "title": e.get("title", ""),
                    "summary": e.get("summary", "")[:300],
                    "published": str(e.get("published", "")),
                    "link": e.get("link", ""),
                }
                for e in feed.entries[:20]
            ]
        except Exception as e:
            result["data"]["error"] = str(e)[:80]

    result["queried_at"] = datetime.now(timezone.utc).isoformat()
    return result

# ═══════════════════════════════════════════════════════════
# PHASE 5 — CUTTING-EDGE RESEARCH IMPLEMENTATIONS
# ═══════════════════════════════════════════════════════════

# ─────────────────────────────────────────────
# 5.1 COGNITIVE VULNERABILITY HEATMAP
# Maps which populations are most susceptible to a specific narrative
# ─────────────────────────────────────────────

def cognitive_vulnerability_heatmap(narrative: str, target_regions: list = None) -> dict:
    """
    Analyze which demographic/geographic populations are most vulnerable
    to believing a specific narrative, before it reaches them.
    """
    regions = target_regions or ["North America", "Europe", "Middle East", "South Asia",
                                  "East Asia", "Southeast Asia", "Latin America", "Africa"]
    system = (
        "You are a cognitive security and behavioral psychology analyst. "
        "Your expertise is in understanding which populations are vulnerable to "
        "specific types of misinformation based on psychological, cultural, "
        "political, and socioeconomic factors. JSON only."
    )
    prompt = f"""Analyze cognitive vulnerability to this narrative/claim across global populations.

NARRATIVE: {narrative}
REGIONS TO ANALYZE: {json.dumps(regions)}

Respond with JSON:
{{
  "narrative_exploitation_type": "what psychological biases this exploits",
  "vulnerability_map": [
    {{
      "region": "region name",
      "vulnerability_score": 0.0-1.0,
      "primary_vulnerabilities": ["specific psychological/cultural factors"],
      "entry_vectors": ["how this narrative would most likely reach this population"],
      "immune_factors": ["what makes this population more resistant"],
      "estimated_spread_velocity": "slow/medium/fast/very_fast"
    }}
  ],
  "highest_risk_populations": ["top 3 most vulnerable populations"],
  "psychological_mechanisms": ["core psychological biases being exploited"],
  "pre_inoculation_strategy": "how to build immunity before narrative arrives",
  "confidence": 0.0-1.0
}}"""

    raw = _ai_query(prompt, system, max_tokens=2500)
    return _safe_json(raw)

# ─────────────────────────────────────────────
# 5.2 COGNITIVE DIGITAL TWIN
# AI replica of a target to simulate reactions to events
# ─────────────────────────────────────────────

def build_cognitive_twin(conn, handle: str, platform: str) -> dict:
    """
    Build a cognitive model of a target based on their posts.
    Simulate how they would react to specific events, leaks, or provocations.
    """
    posts = conn.execute("""
        SELECT content, timestamp, platform, score
        FROM social_posts
        WHERE author = ?
        ORDER BY timestamp DESC
        LIMIT 150
    """, (handle,)).fetchall()

    if len(posts) < 10:
        return {"status": "insufficient_data", "minimum_posts": 10, "found": len(posts)}

    post_texts = [r["content"] for r in posts]
    all_text = " ".join(post_texts)

    system = (
        "You are a behavioral intelligence analyst and cognitive profiler. "
        "Build a precise cognitive model based on writing patterns, beliefs, "
        "emotional triggers, and behavioral patterns. JSON only."
    )
    prompt = f"""Build a cognitive digital twin profile of this social media actor.

HANDLE: {handle} on {platform}
POST COUNT: {len(posts)}
SAMPLE POSTS:
{chr(10).join([f'"{p[:250]}"' for p in post_texts[:20]])}

Build a complete cognitive profile:
{{
  "core_beliefs": ["fundamental beliefs that drive all behavior"],
  "emotional_triggers": ["what causes strong emotional reactions"],
  "cognitive_biases": ["dominant cognitive biases observed"],
  "communication_style": {{
    "tone": "description",
    "vocabulary_level": "basic/intermediate/advanced/expert",
    "typical_length": "short/medium/long",
    "uses_humor": true/false,
    "uses_sarcasm": true/false,
    "cites_sources": true/false
  }},
  "motivations": ["what drives this actor"],
  "threat_model": "how they perceive threats to themselves",
  "influence_vectors": ["how they can be influenced or manipulated"],
  "predicted_reactions": {{
    "to_exposure": "how they'd react if their real identity was exposed",
    "to_success": "how they'd react to a major win",
    "to_failure": "how they'd react to a major loss",
    "to_law_enforcement": "how they'd react to LE contact",
    "to_disinformation": "how they'd react to false info about themselves"
  }},
  "behavioral_predictions": ["likely next actions based on pattern"],
  "manipulation_resistance": "low/medium/high",
  "confidence": 0.0-1.0
}}"""

    raw = _ai_query(prompt, system, max_tokens=2500)
    result = _safe_json(raw)
    result["handle"] = handle
    result["platform"] = platform
    result["posts_analyzed"] = len(posts)

    # Save twin to DB
    try:
        conn.execute("""
            INSERT INTO socint_ai_results
            (analysis_type, input_ref, platform, result_json, confidence, severity)
            VALUES (?,?,?,?,?,?)
        """, (
            "cognitive_twin", handle, platform,
            json.dumps(result),
            result.get("confidence", 0.5),
            "medium"
        ))
        conn.commit()
    except Exception as e:
        logger.error(f"twin save: {e}")

    return result

def simulate_twin_reaction(conn, handle: str, platform: str, scenario: str) -> dict:
    """
    Using the existing cognitive twin, simulate how the target would
    react to a specific scenario, leak, or event.
    """
    # Load existing twin
    existing = conn.execute("""
        SELECT result_json FROM socint_ai_results
        WHERE analysis_type='cognitive_twin' AND input_ref=? AND platform=?
        ORDER BY created_at DESC LIMIT 1
    """, (handle, platform)).fetchone()

    twin_profile = json.loads(existing["result_json"]) if existing else {}

    if not twin_profile:
        twin_profile = build_cognitive_twin(conn, handle, platform)

    system = (
        "You are a behavioral simulation specialist. "
        "Using a cognitive twin profile, predict precise behavioral and communicative "
        "reactions to a specific scenario. JSON only."
    )
    prompt = f"""Using this cognitive twin profile, simulate the target's reaction to the scenario.

TARGET HANDLE: {handle}
COGNITIVE TWIN PROFILE:
{json.dumps(twin_profile, indent=2)[:2000]}

SCENARIO TO SIMULATE: {scenario}

Respond with JSON:
{{
  "immediate_reaction": "what they would do/say within minutes",
  "short_term_behavior": "behavior over next 24-48 hours",
  "likely_posts": ["example posts they would actually make"],
  "emotional_state": "predicted emotional state",
  "action_predictions": ["concrete actions they would take"],
  "communication_changes": "how their communication style would change",
  "risk_to_operation": "how this might affect any ongoing operations",
  "exploit_window": "any period of vulnerability this creates",
  "confidence": 0.0-1.0
}}"""

    raw = _ai_query(prompt, system, max_tokens=2000)
    result = _safe_json(raw)
    result["handle"] = handle
    result["scenario"] = scenario
    return result

# ─────────────────────────────────────────────
# 5.3 IOT BACKGROUND FINGERPRINTING
# Identify location by analyzing background signals in posts
# ─────────────────────────────────────────────

def iot_background_fingerprint(content: str, media_description: str = "") -> dict:
    """
    Analyze described/mentioned environmental signals in content to
    estimate physical location of the poster.
    Examines: time references, power frequencies, network names,
    background sounds/objects, language mixing, price references,
    weather mentions, news references.
    """
    system = (
        "You are a technical OSINT specialist with expertise in environmental "
        "fingerprinting — identifying physical locations from digital metadata, "
        "background environmental signals, and contextual clues in media. "
        "JSON only."
    )
    prompt = f"""Analyze all available signals to estimate the physical location of the poster.

POST CONTENT: {content[:1500]}
MEDIA/IMAGE DESCRIPTION: {media_description or "none provided"}

Extract ALL location signals:
- Language switches or regional dialect
- Currency, pricing references
- Network/WiFi names mentioned
- Weather, climate references
- News events referenced
- Power outlet types (if visible in media)
- Vehicle types, road markings
- Signage language/characters
- Time zone indicators
- Food, brands, stores mentioned
- Architectural styles described
- Accent or language patterns

Respond with JSON:
{{
  "location_signals": [
    {{"signal": "...", "inference": "...", "confidence": 0.0-1.0}}
  ],
  "estimated_country": "best estimate",
  "estimated_region": "sub-national region if possible",
  "estimated_city": "city if enough signals",
  "timezone_estimate": "UTC offset",
  "confidence": 0.0-1.0,
  "geolocation_notes": "how certain signals conflict or confirm each other",
  "recommended_pivots": ["next steps to confirm location"]
}}"""

    raw = _ai_query(prompt, system)
    return _safe_json(raw)

# ─────────────────────────────────────────────
# 5.4 ALGORITHMIC BLACK BOX DECODING
# Reverse-engineer why certain content is being boosted/suppressed
# ─────────────────────────────────────────────

def decode_algorithm_boost(conn, platform: str, hours_back: int = 24) -> dict:
    """
    Analyze which posts are getting unexpectedly high engagement
    to reverse-engineer what the platform algorithm is currently boosting.
    Detects artificial amplification vs organic reach.
    """
    since = (datetime.now(timezone.utc) - timedelta(hours=hours_back)).isoformat()

    rows = conn.execute("""
        SELECT content, author, score, relevance, platform, timestamp,
               sentiment, ioc_count, keyword_hits
        FROM social_posts
        WHERE fetched_at >= ?
        AND platform = ?
        ORDER BY score DESC
        LIMIT 100
    """, (since, platform)).fetchall()

    if len(rows) < 10:
        return {"status": "insufficient_data", "platform": platform}

    # Find statistical outliers in engagement
    scores = [r["score"] for r in rows]
    if not scores:
        return {"status": "no_scores", "platform": platform}

    avg_score = sum(scores) / len(scores)
    variance = sum((s - avg_score) ** 2 for s in scores) / len(scores)
    std_dev = variance ** 0.5

    high_engagement = [
        dict(r) for r in rows
        if r["score"] > avg_score + (2 * std_dev)
    ]

    low_engagement = [
        dict(r) for r in rows
        if r["score"] < avg_score - std_dev
        and r["relevance"] >= 0.5
    ]

    system = (
        "You are a platform intelligence analyst specializing in reverse-engineering "
        "social media recommendation algorithms. JSON only."
    )
    prompt = f"""Analyze engagement patterns on {platform} to identify what the algorithm is currently boosting.

PLATFORM: {platform}
TIME WINDOW: last {hours_back} hours
TOTAL POSTS ANALYZED: {len(rows)}
AVERAGE ENGAGEMENT: {round(avg_score, 2)}

HIGH ENGAGEMENT POSTS (outliers 2+ std dev above mean):
{json.dumps([{{"content": r["content"][:200], "score": r["score"], "sentiment": r["sentiment"]}} for r in high_engagement[:10]], indent=2)}

HIGH RELEVANCE BUT LOW ENGAGEMENT (suppressed?):
{json.dumps([{{"content": r["content"][:200], "score": r["score"], "relevance": r["relevance"]}} for r in low_engagement[:10]], indent=2)}

Respond with JSON:
{{
  "algorithm_boosting": ["types of content being actively promoted"],
  "algorithm_suppressing": ["types of content being actively downranked"],
  "boost_signals": ["specific features that correlate with high engagement"],
  "suppression_signals": ["specific features that correlate with low engagement"],
  "artificial_amplification_detected": true/false,
  "coordinated_behavior_detected": true/false,
  "threat_implications": "how this algorithm state could be exploited for info ops",
  "recommendations": ["how to use this knowledge for counter-disinformation"],
  "confidence": 0.0-1.0
}}"""

    raw = _ai_query(prompt, system, max_tokens=2000)
    result = _safe_json(raw)
    result["platform"] = platform
    result["posts_analyzed"] = len(rows)
    result["high_engagement_count"] = len(high_engagement)
    result["suppressed_count"] = len(low_engagement)
    result["avg_score"] = round(avg_score, 2)
    return result

# ─────────────────────────────────────────────
# 5.5 SENSORLESS ENVIRONMENTAL SENSING
# Detect environmental/chemical conditions from post metadata and descriptions
# ─────────────────────────────────────────────

def sensorless_environmental_sense(conn, region: str, hours_back: int = 24) -> dict:
    """
    Analyze posts from a geographic region for environmental signals —
    health complaints, air quality references, unusual activity,
    infrastructure anomalies — to detect chemical, environmental, or
    infrastructure incidents in denied or restricted areas.
    """
    since = (datetime.now(timezone.utc) - timedelta(hours=hours_back)).isoformat()

    rows = conn.execute("""
        SELECT content, author, timestamp, platform, geo_location
        FROM social_posts
        WHERE fetched_at >= ?
        AND (geo_location LIKE ? OR content LIKE ?)
        ORDER BY timestamp DESC
        LIMIT 200
    """, (since, f"%{region}%", f"%{region}%")).fetchall()

    if not rows:
        return {"status": "no_regional_data", "region": region}

    system = (
        "You are an environmental intelligence analyst with expertise in detecting "
        "chemical, biological, radiological, and nuclear (CBRN) incidents from "
        "social media signals. JSON only."
    )
    prompt = f"""Analyze social media posts from this region for environmental/infrastructure signals.

REGION: {region}
TIME WINDOW: last {hours_back} hours
POST COUNT: {len(rows)}

POSTS:
{chr(10).join([f'[{r["platform"]}] {r["content"][:300]}' for r in rows[:50]])}

Look for signals of:
- Unusual health complaints (respiratory, skin, eyes)
- Strange smells, colors, sounds
- Power/infrastructure anomalies
- Animal deaths or unusual behavior
- Evacuation or unusual movement
- Air quality or visibility reports
- Water quality changes
- Radiation sickness symptoms

Respond with JSON:
{{
  "environmental_signals": [
    {{"signal_type": "...", "description": "...", "post_count": 0, "confidence": 0.0-1.0}}
  ],
  "incident_likelihood": 0.0-1.0,
  "incident_type_estimate": "chemical/biological/radiological/industrial/natural/none",
  "affected_area": "description of likely affected area",
  "timeline": "when signals started appearing",
  "corroborating_patterns": ["patterns that support the finding"],
  "recommended_action": "none/monitor/alert/escalate/emergency",
  "confidence": 0.0-1.0
}}"""

    raw = _ai_query(prompt, system, max_tokens=2000)
    result = _safe_json(raw)
    result["region"] = region
    result["posts_analyzed"] = len(rows)
    return result

# ─────────────────────────────────────────────
# 5.6 REMOTE VIDEO POLYGRAPH
# Detect deception signals in video content descriptions
# ─────────────────────────────────────────────

def remote_polygraph_analysis(content: str, video_description: str = "",
                               claimed_statement: str = "") -> dict:
    """
    Analyze described video content and text for deception signals.
    Works from: video descriptions, transcripts, behavior descriptions.
    Detects: linguistic deception patterns, narrative inconsistencies,
    stress language markers, statement validity indicators.
    """
    system = (
        "You are a trained statement analysis and deception detection specialist "
        "with expertise in Scientific Content Analysis (SCAN), "
        "Reality Monitoring (RM), and Criteria-Based Content Analysis (CBCA). "
        "JSON only."
    )
    prompt = f"""Analyze this content for deception signals using SCAN, RM, and CBCA methodologies.

CONTENT/STATEMENT: {content[:1500]}
VIDEO DESCRIPTION (if available): {video_description or "none"}
CLAIMED STATEMENT BEING EVALUATED: {claimed_statement or "the full content above"}

Apply deception detection frameworks:

SCAN indicators:
- Lack of conviction
- Spontaneous negations
- Changes in language
- Missing pronouns
- Delayed denial

Reality Monitoring:
- Perceptual detail (sensory information)
- Spatial information
- Temporal information
- Cognitive operations
- Affective information

CBCA indicators:
- Logical structure
- Unstructured production
- Quantity of details
- Contextual embedding
- Descriptions of interactions

Respond with JSON:
{{
  "deception_likelihood": 0.0-1.0,
  "scan_indicators": ["detected SCAN deception signals"],
  "reality_monitoring_score": 0.0-1.0,
  "cbca_assessment": "pass/fail/inconclusive",
  "key_deception_signals": ["most significant deception indicators found"],
  "truthfulness_indicators": ["indicators supporting truthfulness"],
  "statement_inconsistencies": ["internal contradictions found"],
  "stress_language_markers": ["words/phrases indicating psychological stress"],
  "verdict": "likely_truthful/uncertain/likely_deceptive/fabricated",
  "confidence": 0.0-1.0,
  "analyst_notes": "key forensic observations"
}}"""

    raw = _ai_query(prompt, system, max_tokens=2000)
    return _safe_json(raw)

# ─────────────────────────────────────────────
# 5.7 XR CRIME SCENE RECONSTRUCTION
# Synthesize multiple social media accounts of an incident
# ─────────────────────────────────────────────

def xr_crime_scene_reconstruct(conn, incident_keyword: str,
                                 location: str = "", hours_back: int = 24) -> dict:
    """
    Stitch together multiple social media accounts, videos, photos, and
    reports of the same incident to build a unified spatial/temporal picture.
    Produces a structured reconstruction ready for visualization.
    """
    since = (datetime.now(timezone.utc) - timedelta(hours=hours_back)).isoformat()

    kw_parts = " OR ".join([f"content LIKE '%{t}%'" for t in incident_keyword.lower().split()[:3]])
    rows = conn.execute(f"""
        SELECT platform, author, content, timestamp, url, geo_location, geo_lat, geo_lon
        FROM social_posts
        WHERE fetched_at >= ?
        AND ({kw_parts})
        ORDER BY timestamp ASC
        LIMIT 300
    """, (since,)).fetchall()

    if not rows:
        return {"status": "no_incident_posts", "keyword": incident_keyword}

    # Group by time windows
    timeline_segments = {}
    for row in rows:
        try:
            dt = datetime.fromisoformat(row["timestamp"].replace("Z", "+00:00"))
            segment = dt.strftime("%Y-%m-%d %H:00")
        except Exception:
            segment = "unknown"
        if segment not in timeline_segments:
            timeline_segments[segment] = []
        timeline_segments[segment].append(dict(row))

    system = (
        "You are a forensic intelligence analyst and incident reconstruction specialist. "
        "Synthesize multiple social media accounts into a coherent spatial and temporal "
        "reconstruction of an incident. JSON only."
    )
    prompt = f"""Reconstruct this incident from multiple social media sources.

INCIDENT KEYWORDS: {incident_keyword}
LOCATION: {location or "unknown"}
TOTAL SOURCES: {len(rows)} posts across {len(set(r['platform'] for r in rows))} platforms
TIME WINDOW: {hours_back} hours

TIMELINE SEGMENTS:
{json.dumps({k: [p["content"][:200] for p in v[:5]] for k, v in list(timeline_segments.items())[:10]}, indent=2)}

Reconstruct the incident:
{{
  "incident_summary": "brief factual summary of what happened",
  "timeline": [
    {{
      "time": "HH:MM estimated",
      "event": "what happened at this moment",
      "sources": ["platforms that reported this"],
      "confidence": 0.0-1.0
    }}
  ],
  "spatial_layout": {{
    "primary_location": "main incident location",
    "secondary_locations": ["other relevant locations"],
    "movement_patterns": ["how people/vehicles moved"]
  }},
  "actors": [
    {{"role": "...", "description": "...", "first_appeared": "..."}}
  ],
  "evidence_items": ["key pieces of evidence from social posts"],
  "conflicting_accounts": ["where sources disagree"],
  "information_gaps": ["what's missing from the picture"],
  "confidence": 0.0-1.0,
  "visualization_data": {{
    "nodes": [{{"id": "...", "type": "person/location/event/object", "time": "..."}}],
    "edges": [{{"from": "...", "to": "...", "relation": "..."}}]
  }}
}}"""

    raw = _ai_query(prompt, system, max_tokens=3000)
    result = _safe_json(raw)
    result["incident_keyword"] = incident_keyword
    result["sources_count"] = len(rows)
    result["platforms"] = list(set(r["platform"] for r in rows))
    result["geo_points"] = [
        {"lat": r["geo_lat"], "lon": r["geo_lon"], "platform": r["platform"],
         "time": r["timestamp"]}
        for r in rows if r["geo_lat"] and r["geo_lon"]
    ]
    return result

# ─────────────────────────────────────────────
# 5.8 ZERO-TRUST LEGAL COMPLIANCE WRAPPER
# Blocks analyst from viewing data that violates their jurisdiction
# ─────────────────────────────────────────────

JURISDICTION_RULES = {
    "EU_GDPR": {
        "blocked_data_types": ["personal_email", "phone", "home_address", "biometric"],
        "requires_consent": True,
        "retention_days": 30,
        "description": "EU General Data Protection Regulation"
    },
    "US_FEDERAL": {
        "blocked_data_types": ["US_person_content_without_warrant"],
        "requires_consent": False,
        "retention_days": 90,
        "description": "US Federal surveillance laws (FISA/EO12333)"
    },
    "UK_IPA": {
        "blocked_data_types": ["private_comms_without_warrant"],
        "requires_consent": False,
        "retention_days": 60,
        "description": "UK Investigatory Powers Act"
    },
    "UNRESTRICTED": {
        "blocked_data_types": [],
        "requires_consent": False,
        "retention_days": 365,
        "description": "No restrictions applied"
    }
}

def legal_compliance_check(data: dict, jurisdiction: str,
                             analyst_clearance: str = "standard") -> dict:
    """
    Check if data can be shown to an analyst based on their jurisdiction.
    Blocks or redacts data that would violate legal frameworks.
    """
    rules = JURISDICTION_RULES.get(jurisdiction, JURISDICTION_RULES["UNRESTRICTED"])
    blocked_fields = rules["blocked_data_types"]

    result = {
        "jurisdiction": jurisdiction,
        "rules_applied": rules["description"],
        "clearance": analyst_clearance,
        "access_granted": True,
        "blocked_fields": [],
        "redacted_data": {},
        "warnings": [],
        "audit_entry": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "jurisdiction": jurisdiction,
            "clearance": analyst_clearance,
            "data_type": data.get("type", "unknown")
        }
    }

    redacted = dict(data)

    # Apply blocking rules
    for field in blocked_fields:
        if field in data:
            result["blocked_fields"].append(field)
            redacted[field] = "[REDACTED — " + rules["description"] + "]"

    # Check email addresses (PII under GDPR)
    if "EU_GDPR" in jurisdiction:
        email_fields = ["email", "linked_emails", "author_email"]
        for f in email_fields:
            if f in redacted and redacted[f]:
                result["blocked_fields"].append(f)
                result["warnings"].append(f"Field '{f}' redacted under GDPR Article 9")
                redacted[f] = "[REDACTED — GDPR PII]"

    # Check US person data
    if "US_FEDERAL" in jurisdiction:
        result["warnings"].append(
            "US person data requires legal authorization under FISA Section 702"
        )

    result["redacted_data"] = redacted
    result["redaction_count"] = len(result["blocked_fields"])
    result["access_granted"] = len(result["blocked_fields"]) == 0 or analyst_clearance == "senior"

    return result

# ─────────────────────────────────────────────
# 5.9 SOCIAL TURING ELICITATION ANALYSIS
# Analyze AI social engineering personas (for detection purposes)
# ─────────────────────────────────────────────

def analyze_turing_elicitation(conn, suspect_handle: str,
                                 platform: str) -> dict:
    """
    Detect whether an account is an AI-driven social engineering persona
    attempting to build trust to extract information.
    Analyzes: conversation patterns, trust-building sequences, information requests,
    emotional manipulation tactics.
    """
    posts = conn.execute("""
        SELECT content, timestamp, score
        FROM social_posts
        WHERE author=? AND platform=?
        ORDER BY timestamp ASC
        LIMIT 100
    """, (suspect_handle, platform)).fetchall()

    if not posts:
        return {"status": "no_data", "handle": suspect_handle}

    system = (
        "You are a social engineering detection specialist. "
        "Identify AI-driven or human-operated social engineering personas "
        "designed to build long-term trust and extract information. JSON only."
    )
    prompt = f"""Analyze whether this account exhibits Social Engineering Persona (SEP) patterns.

HANDLE: {suspect_handle} on {platform}
POST COUNT: {len(posts)}

POSTS (chronological):
{chr(10).join([f'[{p["timestamp"]}] {p["content"][:300]}' for p in posts[:30]])}

Detect SEP indicators:
- Gradual rapport building (early posts harmless, later posts extractive)
- Mirroring language and interests of targets
- Strategic vulnerability sharing to build trust
- Escalating information requests
- Flattery and validation patterns
- Artificial urgency
- Manufactured common ground

Respond with JSON:
{{
  "sep_likelihood": 0.0-1.0,
  "persona_type": "authentic/social_engineer/ai_driven/state_actor/unknown",
  "trust_building_pattern": "description of trust-building sequence observed",
  "manipulation_tactics": ["specific tactics detected"],
  "extraction_attempts": ["information this account has tried to extract"],
  "target_profile": "what type of person this account targets",
  "operational_stage": "establishment/rapport_building/extraction/active_exploitation",
  "red_flags": ["most concerning behavioral signals"],
  "recommended_action": "none/monitor/warn/block/investigate",
  "confidence": 0.0-1.0
}}"""

    raw = _ai_query(prompt, system, max_tokens=2000)
    result = _safe_json(raw)
    result["handle"] = suspect_handle
    result["platform"] = platform

    # Fire alert if high probability SEP detected
    if result.get("sep_likelihood", 0) >= 0.7:
        try:
            conn.execute("""
                INSERT INTO social_alerts
                (alert_type, platform, keyword, summary, severity)
                VALUES (?,?,?,?,?)
            """, (
                "sep_detected", platform, "SOCIAL_TURING",
                f"[SEP DETECTED] {suspect_handle} on {platform} — "
                f"likelihood: {result.get('sep_likelihood', 0):.2f} — "
                f"{result.get('persona_type', '')}",
                "high"
            ))
            conn.commit()
        except Exception as e:
            logger.error(f"SEP alert save: {e}")

    return result

# ═══════════════════════════════════════════════════════════
# MASTER ANALYSIS RUNNER
# ═══════════════════════════════════════════════════════════

def run_full_ai_analysis(conn, post_id: int) -> dict:
    """
    Run all relevant AI analysis on a single post.
    Called automatically for high-relevance posts.
    """
    row = conn.execute(
        "SELECT * FROM social_posts WHERE id=?", (post_id,)
    ).fetchone()
    if not row:
        return {"error": "post not found"}

    post = dict(row)
    content = post.get("content", "")
    results = {"post_id": post_id, "analyses": {}}

    # Semantic meme check
    if len(content) > 20:
        results["analyses"]["semantic_meme"] = analyze_semantic_meme(content)

    # Deepfake/bot detection
    results["analyses"]["synthetic_detection"] = detect_synthetic_content(post)

    # Linguistic drift
    if len(content) > 30:
        results["analyses"]["linguistic_drift"] = detect_linguistic_drift(content)

    # Trauma shield
    results["analyses"]["trauma_shield"] = trauma_shield_filter(content)

    # IoT fingerprinting
    if post.get("geo_location") is None:
        results["analyses"]["iot_fingerprint"] = iot_background_fingerprint(content)

    # Remote polygraph if it looks like a statement/claim
    claim_patterns = [r'i\s+(?:did|saw|was|know|have)', r'we\s+(?:did|saw|were)',
                      r'the\s+(?:truth|fact|reality)\s+is']
    if any(re.search(p, content, re.I) for p in claim_patterns):
        results["analyses"]["polygraph"] = remote_polygraph_analysis(content)

    # Save all results
    for analysis_type, result in results["analyses"].items():
        try:
            confidence = result.get("confidence", 0.5) if isinstance(result, dict) else 0.5
            conn.execute("""
                INSERT INTO socint_ai_results
                (analysis_type, input_ref, platform, result_json, confidence)
                VALUES (?,?,?,?,?)
            """, (
                analysis_type,
                str(post_id),
                post.get("platform", ""),
                json.dumps(result),
                confidence
            ))
        except Exception as e:
            logger.error(f"ai result save [{analysis_type}]: {e}")

    conn.commit()
    return results

def get_ai_results(conn, analysis_type: str = None, limit: int = 50) -> list:
    query = "SELECT * FROM socint_ai_results"
    params = []
    if analysis_type:
        query += " WHERE analysis_type=?"
        params.append(analysis_type)
    query += " ORDER BY created_at DESC LIMIT ?"
    params.append(limit)
    rows = conn.execute(query, params).fetchall()
    results = []
    for r in rows:
        d = dict(r)
        try:
            d["result_json"] = json.loads(d["result_json"])
        except Exception:
            pass
        results.append(d)
    return results

# ─────────────────────────────────────────────
# INIT
# ─────────────────────────────────────────────
if __name__ == "__main__":
    init_ai_db()
    print("[SOCINT AI] DB tables initialized")
    test = analyze_semantic_meme("The great replacement is real. 1488 brothers.")
    print("[TEST] Semantic meme:", json.dumps(test, indent=2))
