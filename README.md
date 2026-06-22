<div align="center">

# 🎯 VHunt

### Cyber Threat Intelligence Fusion & Prediction Platform

[![Python](https://img.shields.io/badge/Python-3.13-blue?style=for-the-badge&logo=python)](https://python.org)
[![Flask](https://img.shields.io/badge/Flask-2.3-black?style=for-the-badge&logo=flask)](https://flask.palletsprojects.com)
[![Routes](https://img.shields.io/badge/API_Routes-521-red?style=for-the-badge)]()
[![Tables](https://img.shields.io/badge/DB_Tables-89-orange?style=for-the-badge)]()
[![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)](LICENSE)

**521 API routes · 71 dashboard pages · 89 DB tables · 69 backend modules · 80+ intel sources**

*Fuses threat intelligence, predicts future attacks, generates novel attack variants, and deceives attackers — all from one self-hosted Flask app.*

</div>

---

## The Problem

Security teams pull threat data from a dozen disconnected sources — VirusTotal, AbuseIPDB, abuse.ch, dark web forums, breach databases, GitHub leak scanners — and almost none of that data tells you what is about to happen. It only tells you what already happened somewhere else. Indicators never expire, so dashboards fill with stale noise. And almost nothing watches the newest attack surface: exposed AI infrastructure, leaked LLM keys, and prompt-injection techniques being shared in public right now.

## What VHunt Does About It

VHunt is a single self-hosted Flask application that fuses **38+ external intelligence sources** and **24 RSS feeds** into one normalized SQLite database, then layers four things most free CTI tools skip entirely:

1. An **AI-driven prediction engine** that forecasts attacks before they're seen in the wild
2. A **mutation engine** that generates realistic novel attack-chain variants from one known pattern
3. An **active deception layer** that baits and fingerprints attackers rather than just logging them
4. Dedicated tracking for **AI/agentic threats** — shadow AI, prompt injection, leaked LLM API keys

---

## By The Numbers

| Metric | Count |
|---|---|
| API Routes | 521 |
| Dashboard Pages | 71 |
| Database Tables | 89 |
| Backend Modules | 69 |
| Intelligence Sources | 80+ |
| Lines of code (web/app.py) | 9,843 |
| Lines of code (modules/) | 41,798 |

---

## Capability Overview

| Capability | What it does |
|---|---|
| IOC Management | Collects, normalizes, and scores malicious IPs/domains/hashes/URLs from 38+ sources |
| Prediction Engine | Forecasts likely future attacks from historical IOC/CVE/TTP patterns using AI |
| Mutation Engine | Breaks one known attack into ATT&CK phases and generates novel, never-seen variant chains |
| Deception Engine | Deploys decoy files, canary tokens, and fake login traps to bait and trace attackers |
| Dark Web Monitor v2 | Tracks ransomware victims, leak forums, mempool transactions, and stealer logs |
| Credential Leak Monitor | Finds your org's leaked email:password combos across breach DBs and dark web |
| Brand Lookalike Monitor | Detects typosquat/homoglyph phishing domains via 7 generation layers |
| Secret Scanner | Finds exposed API keys/tokens in public GitHub repos tied to your org |
| Shadow AI Discovery | Finds unsecured AI infrastructure (open Ollama, exposed vector DBs) on the public internet |
| Prompt Injection Monitor | Tracks newly published jailbreak/injection techniques from Reddit, ArXiv, GitHub |
| AI Model Abuse Tracker | CVE-style feed of AI/ML vulnerabilities being exploited in the wild |
| VA Engine | Scans assets for vulnerabilities, misconfigurations, and maps attack paths |
| Sandbox Integration | Detonates malware samples via CAPE/Hybrid Analysis/Any.Run |
| GRC Engine | Risk scoring (likelihood × impact), compliance, audit, TPRM workflows |
| SOCMINT | Pivots usernames across platforms to build cross-referenced threat actor profiles |
| IOC Decay Scoring | Auto-reduces confidence on aging indicators by type-specific half-life |
| Campaign Clustering | Groups related IOCs into named campaigns by shared infrastructure |
| Plugin System | Add new collectors/exporters without touching the core app |
| STIX/TAXII Export | Industry-standard sharing format, interoperable with MISP/OpenCTI |

---

## Architecture

VHunt is a deliberately monolithic Flask application — nearly all routing and page rendering lives in `web/app.py` (9,843 lines), which calls into a library of 69 specialized backend modules for the actual intelligence logic. One process, one port, one systemd unit.

```
Browser request
  → Flask route in web/app.py matches URL
  → @login_required checks session (modules/auth.py)
  → Route calls into modules/*.py for business logic
  → Module queries SQLite (WAL mode, retry-with-backoff)
  → Module may call external API or local AI provider
  → Result rendered as Jinja2 template or returned as JSON
```
vhunt/

├── web/app.py          → Single Flask entrypoint, all 521 routes

├── web/templates/       → 73 Jinja2 HTML templates

├── modules/             → 69 files, one per feature domain

├── plugins/             → 10 self-contained plugins, hot-discoverable

├── core/config.py       → API key registry, source registry, shared get_db()

├── cli/                 → Standalone CLI tools (3,638 lines)

├── config/config.yaml   → Feed sources, scheduler intervals

├── config/targets.yaml  → Per-organization monitoring targets

└── data/vhunt.db        → SQLite, 89 tables, WAL journal mode

---

## Core Intelligence Features

### IOC Management & Decay Scoring
Normalizes every indicator into one schema with source attribution and confidence scoring. Most CTI tools never expire indicators — an IP flagged malicious 8 months ago still shows "active" forever. VHunt assigns each IOC type a confidence half-life (5 days for C2 IPs, 7 for general IPs, 14 for domains, 30 for file hashes) and recalculates automatically.

### Prediction Engine
Feeds the current IOC database state — campaign activity, CVE timing, TTP frequency — to an AI provider swarm, asking it to forecast near-term attack activity. Self-scores its own accuracy retroactively against what actually happened.

### Mutation Engine — the real mechanic
1. Takes one seed attack pattern (real, observed)
2. Decomposes it into MITRE ATT&CK kill-chain phases
3. For each phase, looks up alternative techniques achieving the same objective
4. Recombines phases into new, internally consistent attack chains
5. Scores each variant for novelty, plausibility, and danger against your own asset data

Mutations are grounded in real ATT&CK relationships and your own environment — not a free-floating LLM brainstorm.

### Active Defense — Deception Engine
Four concrete mechanisms:
- **Nested decoy archives** — zip-in-zip-in-zip files that waste attacker tooling time
- **Canary tokens with delayed callbacks** — logs source IP/timestamp when triggered, with deliberate delay to avoid tipping off the attacker
- **Fake credential-stuffing endpoints** — always "succeeds," silently harvests every attempted credential pair
- **Homoglyph content fingerprinting** — invisible tracking IDs in decoy text, traceable if it surfaces on a leak forum

### Dark Web & Exposure Monitoring
Ransomware victim tracking, mempool transaction watching for ransomware payment signals, stealer log ingestion, credential leak cross-referencing, and a 7-layer brand lookalike domain generator (typosquatting, homoglyph, bitsquatting, soundsquatting, TLD swapping, subdomain insertion, combosquatting).

### AI / Agentic Threat Surface Monitoring
A threat category almost no commercial platform tracks yet:
- Shadow AI Discovery — finds open Ollama instances, exposed vector DBs via FOFA/ZoomEye
- Prompt Injection Monitor — tracks new jailbreak techniques from Reddit/ArXiv/GitHub
- AI Model Abuse Tracker — CVE-style feed for AI/ML vulnerabilities (MITRE ATLAS)
- AI Credential Monitor — specifically searches for leaked LLM provider keys

### SOCMINT — the largest API surface (44 routes)
Identity pivoting: username → linked email → linked domain → resolved IP → owning organization, recording every hop so the reasoning trail is preserved. Uses NetworkX to build social graphs and compute centrality — identifying coordinators vs peripheral accounts.

---

## AI Provider Swarm

Seven backends with task-specific routing:

| Task type | Routing order |
|---|---|
| Prediction / mutation | Groq → Gemini → Mistral → Ollama (local fallback) |
| IOC analysis / chat | **Ollama first** (privacy — sensitive data stays local) → Groq → Gemini |
| MITRE mapping | Mistral → Groq → Ollama |
| News summarization | Cohere → Gemini → Groq |

This is a genuine privacy-tiering decision — sensitive internal data defaults to local inference, not just "call whichever API is configured."

---

## Tech Stack

| Layer | Technology |
|---|---|
| Web framework | Flask 2.3+ |
| WSGI server | Gunicorn (2 sync workers) |
| Database | SQLite 3, WAL mode, 89 tables |
| Templating | Jinja2 — server-rendered, no JS framework |
| AI / LLM | Ollama, Groq, Gemini, Mistral, OpenRouter, Cohere, Anthropic |
| Threat intel standards | STIX 2.1, custom TAXII 2.1 server |
| Documents | WeasyPrint, ReportLab, fpdf2, python-docx |
| Networking | ipwhois, dnspython, python-whois, aiohttp |
| ML / data | pandas, numpy, scikit-learn, networkx |
| Anonymity | Optional Tor routing via SOCKS5 |
| Scheduling | In-process `schedule` library, no Celery/Redis |

---

## Quick Start

```bash
# 1. Clone
git clone https://github.com/Joe8K/VHunt.git
cd VHunt

# 2. Install
pip install -r requirements.txt

# 3. Configure
cp .env.example .env
cp config/config.example.yaml config/config.yaml
# Edit .env and config.yaml with your API keys (see API_KEYS_GUIDE.env for setup help)

# 4. Set a SECRET_KEY (required for production)
echo "SECRET_KEY=$(python3 -c 'import secrets; print(secrets.token_hex(32))')" >> .env

# 5. Launch
python3 web/app.py
# Dashboard → http://localhost:5000
```

**First run:** the app auto-generates a random admin password and prints it to console once. Save it immediately and change it via Settings after first login.

VHunt works out of the box with zero API keys using free sources (ThreatFox, URLHaus, MalwareBazaar, NVD, CISA KEV, Feodo Tracker, SSLBL, MITRE ATT&CK). API keys unlock deeper enrichment.

---

## CLI Tools

```bash
python3 cli/main.py          # Main CLI (3,638 lines of tooling)
python3 cli/vhunt.py         # VHunt operations CLI
python3 cli/mutate_cli.py    # Mutation engine CLI
```

---

## Known Limitations (documented honestly)

This is a fast-moving, AI-assisted solo build. Being upfront about trade-offs:

- **Route-level auth, not global**: Auth is enforced per-route via `@login_required` rather than a global gate. If self-hosting beyond localhost, review which routes you expose and consider adding a `before_request` allowlist gate.
- **Monolithic structure**: Nearly all routing lives in one file (`web/app.py`, ~9,800 lines). Fine at current scale; would benefit from Flask Blueprints if extended further.
- **No JS framework**: Frontend is server-rendered Jinja2 + vanilla JavaScript with `fetch()` calls — a deliberate lightweight choice, not React/Vue.
- **In-process scheduler**: Background jobs run in the same Gunicorn worker as the web app — acceptable at current scale, but a long-running job can momentarily compete for SQLite connections.

---

## Disclaimer

VHunt is built for **defensive security and threat intelligence research**. Only monitor assets you own or have explicit authorization to assess. The deception/honeypot modules are designed to log and trace, not to retaliate against attacking systems.

---

<div align="center">

**Built by [Jithu Mohan K](https://linkedin.com/in/jithumohank18)**
*Cybersecurity enthusiast · CTI Platform Developer*

[LinkedIn](https://linkedin.com/in/jithumohank18) · [GitHub](https://github.com/Joe8K)

</div>
