#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════╗
║          V HUNT — Cyber Threat Intelligence CLI              ║
║          Fusion & Prediction Platform v2.0                   ║
╚══════════════════════════════════════════════════════════════╝
Usage:
  vhunt ioc <value>              Hunt an IOC across all sources
  vhunt predict <seed>           AI-generate novel attack predictions
  vhunt actors                   List threat actors
  vhunt actor <name>             Get actor profile
  vhunt feeds                    Show feed status
  vhunt dashboard                Live dashboard stats
  vhunt blog generate <topic>    Generate intel blog post
  vhunt report <target>          Generate threat report
  vhunt mitre                    MITRE ATT&CK coverage
  vhunt login                    Authenticate
  vhunt live                     Live event stream
"""

import argparse
import asyncio
import aiohttp
import json
import os
import sys
import time
from datetime import datetime
from pathlib import Path

# ── Colors ────────────────────────────────────────────────────────────────────
class C:
    RESET  = "\033[0m"
    BOLD   = "\033[1m"
    DIM    = "\033[2m"
    RED    = "\033[91m"
    GREEN  = "\033[92m"
    YELLOW = "\033[93m"
    BLUE   = "\033[94m"
    PURPLE = "\033[95m"
    CYAN   = "\033[96m"
    WHITE  = "\033[97m"
    GRAY   = "\033[90m"
    BG_RED = "\033[41m"

def red(s):    return f"{C.RED}{s}{C.RESET}"
def green(s):  return f"{C.GREEN}{s}{C.RESET}"
def yellow(s): return f"{C.YELLOW}{s}{C.RESET}"
def blue(s):   return f"{C.BLUE}{s}{C.RESET}"
def purple(s): return f"{C.PURPLE}{s}{C.RESET}"
def cyan(s):   return f"{C.CYAN}{s}{C.RESET}"
def gray(s):   return f"{C.GRAY}{s}{C.RESET}"
def bold(s):   return f"{C.BOLD}{s}{C.RESET}"
def dim(s):    return f"{C.DIM}{s}{C.RESET}"

# ── Config ────────────────────────────────────────────────────────────────────
CONFIG_FILE = Path.home() / ".vhunt" / "config.json"
DEFAULT_API = "http://localhost:8000"

def load_config() -> dict:
    if CONFIG_FILE.exists():
        try:
            return json.loads(CONFIG_FILE.read_text())
        except Exception:
            pass
    return {"api_url": DEFAULT_API, "token": None}

def save_config(cfg: dict):
    CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
    CONFIG_FILE.write_text(json.dumps(cfg, indent=2))

# ── API Client ────────────────────────────────────────────────────────────────
class VHuntAPI:
    def __init__(self):
        self.cfg = load_config()
        self.base = self.cfg.get("api_url", DEFAULT_API).rstrip("/")
        self.token = self.cfg.get("token")

    def headers(self):
        h = {"Content-Type": "application/json"}
        if self.token:
            h["Authorization"] = f"Bearer {self.token}"
        return h

    async def get(self, path: str) -> dict:
        async with aiohttp.ClientSession() as s:
            async with s.get(f"{self.base}{path}", headers=self.headers(),
                             timeout=aiohttp.ClientTimeout(total=30)) as r:
                if r.status == 401:
                    print(red("✗ Authentication required. Run: vhunt login"))
                    sys.exit(1)
                return await r.json()

    async def post(self, path: str, data: dict) -> dict:
        async with aiohttp.ClientSession() as s:
            async with s.post(f"{self.base}{path}", json=data, headers=self.headers(),
                              timeout=aiohttp.ClientTimeout(total=60)) as r:
                return await r.json()

api = VHuntAPI()

# ── Banner ─────────────────────────────────────────────────────────────────────
def banner():
    print(f"""
{cyan('╔══════════════════════════════════════════════════════════════╗')}
{cyan('║')}  {bold(cyan('V  H U N T'))}  {gray('·')}  {dim('Cyber Threat Intelligence Fusion')}              {cyan('║')}
{cyan('║')}  {gray('Prediction Platform v2.0')}  {gray('·')}  {green('● LIVE')}                         {cyan('║')}
{cyan('╚══════════════════════════════════════════════════════════════╝')}
""")

def divider(title=""):
    if title:
        pad = 60 - len(title) - 4
        print(f"\n{cyan('──')} {bold(title)} {cyan('─' * pad)}")
    else:
        print(f"\n{cyan('─' * 62)}")

def severity_badge(sev: str) -> str:
    s = (sev or "").upper()
    if s == "CRITICAL":  return f"{C.BG_RED}{C.WHITE}{C.BOLD} CRITICAL {C.RESET}"
    if s == "HIGH":      return f"{red('█')} {red(bold('HIGH'))}"
    if s == "MEDIUM":    return f"{yellow('█')} {yellow('MEDIUM')}"
    if s == "LOW":       return f"{green('█')} {green('LOW')}"
    return f"{gray('█')} {gray(s or 'UNKNOWN')}"

def verdict_badge(v: str) -> str:
    v = (v or "").upper()
    if v == "MALICIOUS":   return red(bold("⛔ MALICIOUS"))
    if v == "SUSPICIOUS":  return yellow(bold("⚠ SUSPICIOUS"))
    if v == "CLEAN":       return green(bold("✓ CLEAN"))
    if v == "NOT_FOUND":   return gray("○ NOT FOUND")
    return gray(f"? {v}")

def confidence_bar(val: int, width=20) -> str:
    filled = int((val / 100) * width)
    bar = "█" * filled + "░" * (width - filled)
    color = C.RED if val >= 80 else (C.YELLOW if val >= 50 else C.GREEN)
    return f"{color}{bar}{C.RESET} {bold(str(val))}%"

# ── Login ─────────────────────────────────────────────────────────────────────
async def cmd_login(args):
    import getpass
    banner()
    divider("AUTHENTICATION")
    api_url = input(f"  API URL [{api.base}]: ").strip() or api.base
    username = input("  Username: ").strip()
    password = getpass.getpass("  Password: ")

    async with aiohttp.ClientSession() as s:
        async with s.post(f"{api_url}/api/auth/login",
                          json={"username": username, "password": password}) as r:
            if r.status != 200:
                print(red("\n  ✗ Authentication failed"))
                return
            data = await r.json()

    cfg = load_config()
    cfg["api_url"] = api_url
    cfg["token"] = data["token"]
    save_config(cfg)
    print(f"\n  {green('✓')} Authenticated as {bold(data['username'])} [{cyan(data['role'])}]")
    print(f"  {gray('Token saved to ~/.vhunt/config.json')}\n")

# ── IOC Hunt ──────────────────────────────────────────────────────────────────
async def cmd_ioc(args):
    banner()
    value = " ".join(args.value)
    divider(f"IOC HUNT: {value}")
    print(f"  {gray('Querying 61 intelligence sources...')}")

    spinner_chars = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
    for i in range(12):
        print(f"\r  {cyan(spinner_chars[i % len(spinner_chars)])} Enriching IOC...", end="", flush=True)
        await asyncio.sleep(0.15)

    try:
        result = await api.get(f"/api/ioc/search?q={value}")
    except Exception as e:
        print(f"\n  {red('✗')} API error: {e}")
        print(f"  {gray('Make sure V Hunt backend is running: vhunt-server')}")
        return

    print(f"\r  {green('✓')} Enrichment complete                    \n")

    # Main verdict
    print(f"  {'Verdict':20s} {verdict_badge(result.get('verdict',''))}")
    print(f"  {'Severity':20s} {severity_badge(result.get('severity',''))}")
    print(f"  {'Confidence':20s} {confidence_bar(result.get('confidence', 0))}")
    print(f"  {'Type':20s} {cyan(result.get('type','unknown').upper())}")

    if result.get('country'):
        print(f"  {'Country':20s} {result.get('country','')}")
    if result.get('asn'):
        print(f"  {'ASN':20s} {result.get('asn','')}")
    if result.get('tags'):
        print(f"  {'Tags':20s} {' '.join(yellow(f'[{t}]') for t in result.get('tags',[])[:8])}")

    # Source breakdown
    divider("SOURCE RESULTS")
    sources = result.get("sources", [])
    useful = [s for s in sources if isinstance(s, dict) and s.get("verdict") not in ("n/a", "error", "no_key", None)]
    if useful:
        for src in useful:
            v = src.get("verdict", "")
            icon = "⛔" if v == "malicious" else ("⚠" if v in ("suspicious","vulnerability") else "✓")
            color = red if v == "malicious" else (yellow if v in ("suspicious","vulnerability") else green)
            conf = src.get("confidence", 0)
            name = src.get("source", "Unknown")
            details = ""
            if src.get("malware_family"): details += f" | {purple(src['malware_family'])}"
            if src.get("malware"):        details += f" | {purple(src['malware'])}"
            if src.get("cvss_score"):     details += f" | CVSS {red(str(src['cvss_score']))}"
            if src.get("open_ports_count"): details += f" | Ports: {src['open_ports_count']}"
            if src.get("pulse_count"):    details += f" | Pulses: {src['pulse_count']}"
            print(f"  {color(icon)} {bold(name):30s} {color(v.upper()):20s} {gray(str(conf)+'%')}{details}")
    else:
        print(f"  {gray('No malicious findings across queried sources')}")

    # CVE specific
    nvd = next((s for s in sources if s.get("source") == "NVD" and s.get("verdict") == "vulnerability"), None)
    if nvd:
        divider("VULNERABILITY DETAILS")
        print(f"  CVSS Score : {red(bold(str(nvd.get('cvss_score',0))))} / 10.0")
        print(f"  Vector     : {gray(nvd.get('cvss_vector',''))}")
        print(f"  Published  : {nvd.get('published','')}")
        desc = nvd.get("description","")
        if desc:
            # Word-wrap at 58 chars
            words = desc.split()
            line = "  Description: "
            for w in words:
                if len(line) + len(w) > 72:
                    print(line)
                    line = "               " + w + " "
                else:
                    line += w + " "
            if line.strip():
                print(line)

    # Shodan ports
    sh = next((s for s in sources if s.get("source") == "Shodan" and s.get("ports")), None)
    if sh:
        divider("SHODAN SCAN DATA")
        print(f"  Open Ports : {' '.join(cyan(str(p)) for p in sh.get('ports',[])[:15])}")
        if sh.get("vulnerabilities"):
            print(f"  Vulns      : {' '.join(red(v) for v in sh['vulnerabilities'][:5])}")
        if sh.get("os"):
            print(f"  OS         : {sh.get('os','')}")
        if sh.get("org"):
            print(f"  Org        : {sh.get('org','')}")

    print(f"\n  {gray('Queried at:')} {result.get('queried_at','')}\n")

# ── AI Predict ────────────────────────────────────────────────────────────────
async def cmd_predict(args):
    banner()
    seed = " ".join(args.seed) if args.seed else args.seed
    if not seed:
        seed = input(f"  {cyan('Seed attack pattern:')} ").strip()
    
    sector = getattr(args, 'sector', 'All Sectors') or 'All Sectors'
    n = getattr(args, 'count', 2) or 2

    divider("AI ATTACK PATTERN PREDICTION ENGINE")
    print(f"  {gray('Seed:')} {dim(seed[:80])}")
    print(f"  {gray('Sector:')} {cyan(sector)}")
    print(f"  {purple('⚡ Synthesizing novel attack patterns via Claude AI...')}\n")

    spinner_chars = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
    done = False

    async def spin():
        i = 0
        msgs = ["Analyzing seed pattern...", "Correlating 61 sources...",
                "Extracting TTPs...", "Synthesizing novel vectors...",
                "Computing confidence scores...", "Finalizing predictions..."]
        while not done:
            msg = msgs[min(i // 8, len(msgs)-1)]
            print(f"\r  {purple(spinner_chars[i % len(spinner_chars)])} {gray(msg)}   ", end="", flush=True)
            await asyncio.sleep(0.1)
            i += 1

    spin_task = asyncio.create_task(spin())
    try:
        result = await api.post("/api/predict/generate", {
            "seed_attack": seed,
            "sector": sector,
            "num_predictions": n
        })
    except Exception as e:
        done = True
        print(f"\n  {red('✗')} API error: {e}")
        return
    done = True
    await asyncio.sleep(0.1)
    spin_task.cancel()
    print(f"\r  {green('✓')} {n} novel attack prediction(s) generated            \n")

    predictions = result.get("predictions", [])
    meta = result.get("synthesis_metadata", {})

    for i, pred in enumerate(predictions, 1):
        sev = pred.get("severity", "HIGH")
        sev_color = red if sev == "CRITICAL" else yellow
        print(f"\n  {cyan(f'PREDICTION {i}/{len(predictions)}')} {gray('─'*40)}")
        print(f"  {bold(pred.get('title',''))}")
        print(f"  {sev_color(f'[{sev}]')}  Confidence: {confidence_bar(pred.get('confidence',50))}")
        print(f"\n  {gray('Sector    :')} {pred.get('sector','')}")
        print(f"  {gray('Vector    :')} {pred.get('attack_vector','')}")
        print(f"  {gray('Timeline  :')} {yellow(pred.get('timeline',''))}")

        desc = pred.get("description","")
        if desc:
            print(f"\n  {gray('Analysis  :')}")
            words = desc.split()
            line = "    "
            for w in words:
                if len(line) + len(w) > 70:
                    print(line)
                    line = "    " + w + " "
                else:
                    line += w + " "
            if line.strip():
                print(line)

        if pred.get("novel_elements"):
            print(f"\n  {purple('◆ Novel Element:')} {pred['novel_elements'][:120]}")

        techs = pred.get("mitre_techniques",[])
        if techs:
            print(f"\n  {gray('MITRE     :')} {' '.join(cyan(t) for t in techs[:8])}")

        indicators = pred.get("early_warning_indicators",[])
        if indicators:
            print(f"\n  {yellow('⚡ Early Warning Indicators:')}")
            for ind in indicators[:3]:
                print(f"    {gray('·')} {ind}")

        mitigations = pred.get("recommended_mitigations",[])
        if mitigations:
            print(f"\n  {green('🛡 Recommended Mitigations:')}")
            for m in mitigations[:3]:
                print(f"    {gray('·')} {m}")

        reasoning = pred.get("confidence_reasoning","")
        if reasoning:
            print(f"\n  {gray('Reasoning :')} {dim(reasoning[:120])}")

    if meta:
        divider("SYNTHESIS METADATA")
        print(f"  Sources considered : {', '.join(meta.get('sources_considered',[])[:5])}")
        print(f"  Pattern correlations: {meta.get('pattern_correlation_count',0)}")
        print(f"  Overall threat level: {red(bold(meta.get('overall_threat_level','UNKNOWN')))}")
        if meta.get("note"):
            print(f"\n  {yellow('Note:')} {meta['note']}")
    print()

# ── Dashboard ─────────────────────────────────────────────────────────────────
async def cmd_dashboard(args):
    banner()
    divider("LIVE DASHBOARD")
    try:
        stats = await api.get("/api/dashboard/stats")
        malware = await api.get("/api/dashboard/malware-trends")
    except Exception as e:
        print(f"  {red('✗')} Cannot connect to V Hunt API: {e}")
        print(f"  {gray('Start the server first: vhunt-server')}")
        return

    # Stats grid
    print(f"  {'Critical Threats':25s} {red(bold(str(stats.get('critical_threats',0)))):30s}")
    print(f"  {'Total IOCs':25s} {cyan(bold(str(stats.get('total_iocs',0)))):30s}")
    print(f"  {'Sources Online':25s} {green(str(stats.get('sources_online',0))) + gray(f'/{stats.get(\"sources_total\",61)}'):30s}")
    print(f"  {'AI Predictions':25s} {purple(str(stats.get('predictions_made',0))):30s}")
    print(f"  {'Events (24h)':25s} {yellow(str(stats.get('events_24h',0))):30s}")

    # Malware trends
    divider("TOP MALWARE FAMILIES")
    families = malware.get("families", [])
    max_det = max((f.get("detections",1) for f in families), default=1)
    for fam in families[:7]:
        name = fam.get("name","")
        det = fam.get("detections",0)
        delta = fam.get("delta","")
        trend = fam.get("trend","")
        bar_len = int((det / max_det) * 30)
        bar = "█" * bar_len
        color = red if trend == "up" else green
        delta_str = red(delta) if "+" in delta else green(delta)
        print(f"  {name:20s} {color(bar):40s} {cyan(str(det)):8s} {delta_str}")

    print()

# ── Threat Actors ─────────────────────────────────────────────────────────────
async def cmd_actors(args):
    banner()
    divider("THREAT ACTOR DATABASE")
    try:
        actors = await api.get("/api/actors/")
    except Exception as e:
        print(f"  {red('✗')} API error: {e}")
        return

    print(f"  {gray('Name'):25s} {gray('Origin'):8s} {gray('Campaigns'):12s} {gray('Severity'):12s} {gray('Last Activity')}")
    print(f"  {gray('─'*70)}")
    for a in actors:
        sev = a.get("severity","")
        sev_color = red if sev == "CRITICAL" else yellow
        campaigns = a.get("active_campaigns",0)
        camp_str = red(f"● {campaigns} active") if campaigns > 0 else gray("inactive")
        origin = a.get("origin_country","??")
        flag = {"CN":"🇨🇳","RU":"🇷🇺","KP":"🇰🇵","IR":"🇮🇷","WESTERN":"🌐"}.get(origin, "🌍")
        print(f"  {bold(a['name']):25s} {flag+' '+origin:10s} {camp_str:20s} {sev_color(f'[{sev}]'):15s}")
    print()

async def cmd_actor(args):
    banner()
    name = " ".join(args.name)
    divider(f"ACTOR PROFILE: {name.upper()}")
    try:
        actor = await api.get(f"/api/actors/{name}")
    except Exception as e:
        print(f"  {red('✗')} Actor not found: {e}")
        return

    sev = actor.get("severity","")
    print(f"  {bold('Name'):<20s} {cyan(bold(actor['name']))}")
    print(f"  {'Aliases':<20s} {', '.join(actor.get('aliases',[]))}")
    print(f"  {'Origin':<20s} {actor.get('origin_country','')}")
    print(f"  {'Motivation':<20s} {actor.get('motivation','')}")
    print(f"  {'Active Since':<20s} {actor.get('active_since','')}")
    print(f"  {'Severity':<20s} {severity_badge(sev)}")
    print(f"  {'Active Campaigns':<20s} {red(str(actor.get('active_campaigns',0)))}")

    desc = actor.get("description","")
    if desc:
        print(f"\n  {gray('Profile:')}")
        words = desc.split()
        line = "    "
        for w in words:
            if len(line) + len(w) > 70:
                print(line)
                line = "    " + w + " "
            else:
                line += w + " "
        if line.strip():
            print(line)

    techs = actor.get("techniques",[])
    if techs:
        print(f"\n  {gray('MITRE Techniques:')}")
        print(f"    {' '.join(cyan(t) for t in techs)}")
    print()

# ── Feeds ─────────────────────────────────────────────────────────────────────
async def cmd_feeds(args):
    banner()
    divider("INTELLIGENCE FEED STATUS")
    try:
        sources = await api.get("/api/feeds/sources")
        stats = await api.get("/api/feeds/stats")
    except Exception as e:
        print(f"  {red('✗')} API error: {e}")
        return

    print(f"  Total: {bold(str(stats['total']))}  "
          f"Online: {green(str(stats['online']))}  "
          f"Limited: {yellow(str(stats['limited']))}  "
          f"Offline: {red(str(stats['offline']))}\n")

    cat = None
    for src in sources:
        if src["category"] != cat:
            cat = src["category"]
            print(f"\n  {cyan(bold(cat.upper()))}")
        status = src.get("status","")
        if status == "ok":
            icon, color = "●", green
        elif status == "limited":
            icon, color = "◐", yellow
        else:
            icon, color = "✕", red
        print(f"    {color(icon)} {src['name']:30s} {gray(src.get('url',''))}")
    print()

# ── MITRE ─────────────────────────────────────────────────────────────────────
async def cmd_mitre(args):
    banner()
    divider("MITRE ATT&CK COVERAGE")
    try:
        coverage = await api.get("/api/mitre/coverage")
    except Exception as e:
        print(f"  {red('✗')} API error: {e}")
        return

    tactics = coverage.get("tactics",[])
    total_obs = coverage.get("total_observations",0)
    max_count = max((t["count"] for t in tactics), default=1)

    print(f"  Total Observations: {cyan(bold(str(total_obs)))}")
    print(f"  Tactics Covered   : {cyan(str(len(tactics)))}/14\n")

    for t in tactics:
        count = t.get("count",0)
        bar_len = int((count / max_count) * 25)
        bar = "█" * bar_len + "░" * (25 - bar_len)
        intensity = count / max_count
        color = red if intensity > 0.7 else (yellow if intensity > 0.4 else blue)
        print(f"  {t['id']:8s} {t['name']:20s} {color(bar)} {cyan(str(count))}")
    print()

# ── Blog ──────────────────────────────────────────────────────────────────────
async def cmd_blog(args):
    banner()
    topic = " ".join(args.topic) if args.topic else "latest cyber threats"
    style = getattr(args, 'style', 'technical blog post')
    divider(f"INTEL BLOG GENERATOR")
    print(f"  {gray('Topic:')} {topic}")
    print(f"  {purple('⚡ Generating with Claude AI...')}\n")

    done = False
    spinner = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
    async def spin():
        i = 0
        while not done:
            print(f"\r  {purple(spinner[i%10])} Writing threat intelligence post...", end="", flush=True)
            await asyncio.sleep(0.1)
            i += 1
    t = asyncio.create_task(spin())
    try:
        result = await api.post("/api/predict/blog", {"topic": topic, "style": style})
    except Exception as e:
        done = True
        print(f"\n  {red('✗')} {e}")
        return
    done = True
    t.cancel()
    print(f"\r  {green('✓')} Blog post generated                      \n")

    sev = result.get("severity","INFO")
    sev_color = red if sev=="CRITICAL" else (yellow if sev=="HIGH" else cyan)
    print(f"  {sev_color(f'[{sev}]')} {bold(result.get('title',''))}\n")

    excerpt = result.get("excerpt","")
    if excerpt:
        print(f"  {gray(excerpt)}\n")

    content = result.get("content","")
    if content:
        print(f"  {'─'*60}")
        for line in content.split("\n"):
            if line.startswith("##"):
                print(f"\n  {cyan(bold(line.replace('##','').strip()))}")
            elif line.startswith("#"):
                print(f"\n  {bold(cyan(line.replace('#','').strip()))}")
            elif line.strip():
                # Wrap at 70 chars
                words = line.split()
                cur = "  "
                for w in words:
                    if len(cur) + len(w) > 72:
                        print(cur)
                        cur = "  " + w + " "
                    else:
                        cur += w + " "
                if cur.strip():
                    print(cur)

    tags = result.get("tags",[])
    if tags:
        print(f"\n  {gray('Tags:')} {' '.join(yellow(f'[{t}]') for t in tags)}")

    iocs = result.get("iocs",[])
    if iocs:
        print(f"\n  {red('IOCs Extracted:')}")
        for ioc in iocs[:5]:
            print(f"    {gray('·')} {cyan(ioc.get('value',''))} [{ioc.get('type','')}]")
    print()

# ── Report ────────────────────────────────────────────────────────────────────
async def cmd_report(args):
    banner()
    target = " ".join(args.target)
    rtype = getattr(args, 'type', 'Threat Actor Profile')
    divider(f"REPORT GENERATOR")
    print(f"  {gray('Target:')} {bold(target)}")
    print(f"  {gray('Type  :')} {rtype}\n")

    done = False
    sp = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
    async def spin():
        i = 0
        while not done:
            print(f"\r  {cyan(sp[i%10])} Compiling intelligence report...", end="", flush=True)
            await asyncio.sleep(0.1)
            i += 1
    t = asyncio.create_task(spin())
    try:
        result = await api.post("/api/reports/generate", {"report_type": rtype, "target": target})
    except Exception as e:
        done = True
        print(f"\n  {red('✗')} {e}")
        return
    done = True
    t.cancel()
    print(f"\r  {green('✓')} Report generated (ID: {result.get('id','?')})            \n")

    content = result.get("content","")
    for line in content.split("\n"):
        if line.startswith("##"):
            print(f"\n  {cyan(bold(line))}")
        elif line.startswith("#"):
            print(f"\n  {bold(line)}")
        else:
            print(f"  {line}")
    print()

# ── Live stream ───────────────────────────────────────────────────────────────
async def cmd_live(args):
    banner()
    divider("LIVE THREAT EVENT STREAM")
    print(f"  {gray('Streaming live events... Press Ctrl+C to stop')}\n")

    seen_ids = set()
    while True:
        try:
            events = await api.get("/api/feeds/live?limit=10")
            for ev in reversed(events):
                eid = ev.get("id")
                if eid not in seen_ids:
                    seen_ids.add(eid)
                    sev = ev.get("severity","INFO")
                    sev_color = red if sev in ("CRITICAL","HIGH") else (yellow if sev=="MEDIUM" else gray)
                    ts = ev.get("timestamp","")[:19]
                    src = ev.get("source","")
                    title = ev.get("title","")
                    print(f"  {gray(ts)} {sev_color(f'[{sev}]'):15s} {cyan(src):20s} {title}")
        except KeyboardInterrupt:
            break
        except Exception as e:
            print(f"  {red('✗')} Stream error: {e}")
        await asyncio.sleep(5)

# ── Configure ─────────────────────────────────────────────────────────────────
async def cmd_config(args):
    banner()
    divider("CONFIGURATION")
    cfg = load_config()
    print(f"  Config file : {CONFIG_FILE}")
    print(f"  API URL     : {cyan(cfg.get('api_url', DEFAULT_API))}")
    print(f"  Authenticated: {green('Yes') if cfg.get('token') else red('No (run: vhunt login)')}")

    if getattr(args, 'set_url', None):
        cfg["api_url"] = args.set_url
        save_config(cfg)
        print(f"\n  {green('✓')} API URL set to: {args.set_url}")
    print()

# ── Main ──────────────────────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(
        prog="vhunt",
        description="V Hunt - Cyber Threat Intelligence CLI",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__
    )
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    # login
    sub.add_parser("login", help="Authenticate with V Hunt server")

    # ioc
    p_ioc = sub.add_parser("ioc", help="Hunt an IOC across all sources")
    p_ioc.add_argument("value", nargs="+", help="IP, domain, hash, URL, or CVE")

    # predict
    p_pred = sub.add_parser("predict", help="AI-generate novel attack predictions")
    p_pred.add_argument("seed", nargs="*", help="Seed attack pattern")
    p_pred.add_argument("--sector", default="All Sectors", help="Target sector")
    p_pred.add_argument("--count", type=int, default=2, help="Number of predictions")

    # actors / actor
    sub.add_parser("actors", help="List all tracked threat actors")
    p_actor = sub.add_parser("actor", help="Get specific actor profile")
    p_actor.add_argument("name", nargs="+", help="Actor name")

    # feeds
    sub.add_parser("feeds", help="Show intelligence feed status")

    # dashboard
    sub.add_parser("dashboard", help="Live dashboard stats")

    # mitre
    sub.add_parser("mitre", help="MITRE ATT&CK coverage")

    # blog
    p_blog = sub.add_parser("blog", help="Generate intel blog post")
    p_blog.add_argument("topic", nargs="*", help="Blog topic")
    p_blog.add_argument("--style", default="technical blog post")

    # report
    p_rep = sub.add_parser("report", help="Generate threat report")
    p_rep.add_argument("target", nargs="+", help="Target (actor, malware, CVE...)")
    p_rep.add_argument("--type", default="Threat Actor Profile")

    # live
    sub.add_parser("live", help="Live threat event stream")

    # config
    p_cfg = sub.add_parser("config", help="Show/set configuration")
    p_cfg.add_argument("--set-url", metavar="URL", help="Set API URL")

    args = parser.parse_args()

    cmd_map = {
        "login":     cmd_login,
        "ioc":       cmd_ioc,
        "predict":   cmd_predict,
        "dashboard": cmd_dashboard,
        "actors":    cmd_actors,
        "actor":     cmd_actor,
        "feeds":     cmd_feeds,
        "mitre":     cmd_mitre,
        "blog":      cmd_blog,
        "report":    cmd_report,
        "live":      cmd_live,
        "config":    cmd_config,
    }

    if not args.command:
        banner()
        print(f"  {gray('Usage:')} vhunt <command> [args]\n")
        print(f"  {cyan('Commands:')}")
        for cmd, fn in cmd_map.items():
            doc = fn.__doc__ or ""
            print(f"    {bold(f'vhunt {cmd}'):30s} {gray(doc.strip().split(chr(10))[0][:50])}")
        print(f"\n  {gray('Examples:')}")
        print(f"    {dim('vhunt login')}")
        print(f"    {dim('vhunt ioc 185.220.101.47')}")
        print(f"    {dim('vhunt predict \"LockBit ransomware targeting healthcare\"')}")
        print(f"    {dim('vhunt actors')}")
        print(f"    {dim('vhunt live')}")
        print()
        return

    fn = cmd_map.get(args.command)
    if fn:
        try:
            asyncio.run(fn(args))
        except KeyboardInterrupt:
            print(f"\n  {gray('Interrupted.')}\n")
    else:
        print(f"  {red('Unknown command:')} {args.command}")

if __name__ == "__main__":
    main()
