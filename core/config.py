"""
V Hunt - Core Configuration & Database Manager
"""
import os
import json
import sqlite3
import hashlib
from pathlib import Path
from datetime import datetime
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

BASE_DIR = Path(__file__).parent.parent
DATA_DIR = BASE_DIR / "data"
REPORTS_DIR = BASE_DIR / "reports"
CONFIG_DIR = BASE_DIR / "config"

# Ensure directories exist
for d in [DATA_DIR, REPORTS_DIR, CONFIG_DIR]:
    d.mkdir(parents=True, exist_ok=True)

DB_PATH = DATA_DIR / os.getenv("VHUNT_DB_PATH", "vhunt.db").replace("data/", "")

# ─── API KEYS ─────────────────────────────────────────────────────────────────
KEYS = {
    "anthropic":       os.getenv("ANTHROPIC_API_KEY", ""),
    "virustotal":      os.getenv("VIRUSTOTAL_API_KEY", ""),
    "hybrid_analysis": os.getenv("HYBRID_ANALYSIS_API_KEY", ""),
    "anyrun":          os.getenv("ANYRUN_API_KEY", ""),
    "opswat":          os.getenv("OPSWAT_API_KEY", ""),
    "joesandbox":      os.getenv("JOESANDBOX_API_KEY", ""),
    "otx":             os.getenv("OTX_API_KEY", ""),
    "pulsedive":       os.getenv("PULSEDIVE_API_KEY", ""),
    "ibm_xforce":      os.getenv("IBM_XFORCE_API_KEY", ""),
    "ibm_xforce_pass": os.getenv("IBM_XFORCE_API_PASS", ""),
    "greynoise":       os.getenv("GREYNOISE_API_KEY", ""),
    "misp_url":        os.getenv("MISP_URL", ""),
    "misp":            os.getenv("MISP_API_KEY", ""),
    "opencti_url":     os.getenv("OPENCTI_URL", ""),
    "opencti":         os.getenv("OPENCTI_API_KEY", ""),
    "shodan":          os.getenv("SHODAN_API_KEY", ""),
    "censys_id":       os.getenv("CENSYS_API_ID", ""),
    "censys_secret":   os.getenv("CENSYS_API_SECRET", ""),
    "riskiq_user":     os.getenv("RISKIQ_USER", ""),
    "riskiq":          os.getenv("RISKIQ_KEY", ""),
    "phishtank":       os.getenv("PHISHTANK_API_KEY", ""),
    "vulners":         os.getenv("VULNERS_API_KEY", ""),
}

TOR_PROXY = os.getenv("TOR_PROXY", "socks5h://127.0.0.1:9050")
TOR_ENABLED = os.getenv("TOR_ENABLED", "false").lower() == "true"

# ─── SOURCE REGISTRY ──────────────────────────────────────────────────────────
SOURCES = {
    # Malware Repositories
    "malwarebazaar":    {"name": "MalwareBazaar (abuse.ch)",      "type": "malware",    "free": True,  "url": "https://mb-api.abuse.ch/api/v1/"},
    "urlhaus":          {"name": "URLHaus (abuse.ch)",             "type": "malware",    "free": True,  "url": "https://urlhaus-api.abuse.ch/v1/"},
    "threatfox":        {"name": "ThreatFox (abuse.ch)",           "type": "ioc",        "free": True,  "url": "https://threatfox-api.abuse.ch/api/v1/"},
    "feodo":            {"name": "Feodo Tracker (abuse.ch)",       "type": "botnet",     "free": True,  "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.json"},
    "sslbl":            {"name": "SSLBL (abuse.ch)",               "type": "ssl",        "free": True,  "url": "https://sslbl.abuse.ch/blacklist/sslipblacklist.json"},
    "malpedia":         {"name": "Malpedia",                       "type": "malware",    "free": True,  "url": "https://malpedia.caad.fkie.fraunhofer.de/api/"},
    "otx":              {"name": "AlienVault OTX",                 "type": "threat",     "free": True,  "key": "otx"},
    "threatminer":      {"name": "ThreatMiner",                    "type": "threat",     "free": True,  "url": "https://api.threatminer.org/v2/"},
    "virustotal":       {"name": "VirusTotal",                     "type": "malware",    "free": True,  "key": "virustotal"},
    "hybrid_analysis":  {"name": "Hybrid Analysis",               "type": "malware",    "free": True,  "key": "hybrid_analysis"},
    "greynoise":        {"name": "GreyNoise",                      "type": "network",    "free": True,  "key": "greynoise"},
    "shodan":           {"name": "Shodan",                         "type": "network",    "free": False, "key": "shodan"},
    "censys":           {"name": "Censys",                         "type": "network",    "free": False, "key": "censys_id"},
    "pulsedive":        {"name": "Pulsedive",                      "type": "threat",     "free": True,  "key": "pulsedive"},
    "ibm_xforce":       {"name": "IBM X-Force Exchange",           "type": "threat",     "free": True,  "key": "ibm_xforce"},
    "phishtank":        {"name": "PhishTank",                      "type": "phishing",   "free": True,  "key": "phishtank"},
    "openphish":        {"name": "OpenPhish",                      "type": "phishing",   "free": True,  "url": "https://openphish.com/feed.txt"},
    "nvd":              {"name": "NVD (NIST)",                     "type": "vuln",       "free": True,  "url": "https://services.nvd.nist.gov/rest/json/cves/2.0"},
    "cve":              {"name": "CVE (MITRE)",                    "type": "vuln",       "free": True,  "url": "https://cveawg.mitre.org/api/cve/"},
    "osv":              {"name": "OSV (Google)",                   "type": "vuln",       "free": True,  "url": "https://api.osv.dev/v1/"},
    "vulners":          {"name": "Vulners",                        "type": "vuln",       "free": False, "key": "vulners"},
    "mitre_attack":     {"name": "MITRE ATT&CK",                   "type": "framework",  "free": True,  "url": "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"},
    "mitre_capec":      {"name": "MITRE CAPEC",                    "type": "framework",  "free": True,  "url": "https://capec.mitre.org/data/json/capec.json"},
    "cisa_kev":         {"name": "CISA KEV",                       "type": "vuln",       "free": True,  "url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"},
    "shadowserver":     {"name": "Shadowserver Foundation",        "type": "network",    "free": True,  "url": "https://dl.shadowserver.org/"},
    "emerging_threats": {"name": "Emerging Threats",               "type": "rules",      "free": True,  "url": "https://rules.emergingthreats.net/"},
    # News Sources
    "bleepingcomputer": {"name": "BleepingComputer",               "type": "news",       "free": True,  "url": "https://www.bleepingcomputer.com/feed/"},
    "hackernews":       {"name": "The Hacker News",                "type": "news",       "free": True,  "url": "https://feeds.feedburner.com/TheHackersNews"},
    "darkreading":      {"name": "Dark Reading",                   "type": "news",       "free": True,  "url": "https://www.darkreading.com/rss.xml"},
    "therecord":        {"name": "The Record",                     "type": "news",       "free": True,  "url": "https://therecord.media/feed"},
    "securityweek":     {"name": "SecurityWeek",                   "type": "news",       "free": True,  "url": "https://feeds.feedburner.com/securityweek"},
    "sans_isc":         {"name": "SANS ISC",                       "type": "news",       "free": True,  "url": "https://isc.sans.edu/rssfeed_full.xml"},
    "cisco_talos":      {"name": "Cisco Talos",                    "type": "research",   "free": True,  "url": "https://blog.talosintelligence.com/feeds/posts/default"},
    "unit42":           {"name": "Unit 42 (Palo Alto)",            "type": "research",   "free": True,  "url": "https://unit42.paloaltonetworks.com/feed/"},
    "checkpoint":       {"name": "Check Point Research",           "type": "research",   "free": True,  "url": "https://research.checkpoint.com/feed/"},
    "crowdstrike":      {"name": "CrowdStrike Blog",               "type": "research",   "free": True,  "url": "https://www.crowdstrike.com/blog/feed/"},
    "kaspersky":        {"name": "Kaspersky Securelist",           "type": "research",   "free": True,  "url": "https://securelist.com/feed/"},
    "sophos":           {"name": "Sophos News",                    "type": "research",   "free": True,  "url": "https://news.sophos.com/en-us/feed/"},
    "microsoft_msrc":   {"name": "Microsoft MSRC",                 "type": "vuln",       "free": True,  "url": "https://msrc.microsoft.com/blog/feed"},
    "google_p0":        {"name": "Google Project Zero",            "type": "research",   "free": True,  "url": "https://googleprojectzero.blogspot.com/feeds/posts/default"},
    "trendmicro":       {"name": "Trend Micro",                    "type": "research",   "free": True,  "url": "https://www.trendmicro.com/en_us/research.rss"},
    "eset":             {"name": "ESET Research",                  "type": "research",   "free": True,  "url": "https://www.welivesecurity.com/feed/"},
    "malwarebytes":     {"name": "Malwarebytes Labs",              "type": "research",   "free": True,  "url": "https://www.malwarebytes.com/blog/feed/"},
    "cert_in":          {"name": "CERT-In (India)",                "type": "cert",       "free": True,  "url": "https://www.cert-in.org.in/"},
    "krebs":            {"name": "KrebsOnSecurity",                "type": "news",       "free": True,  "url": "https://krebsonsecurity.com/feed/"},
    "honeydb":          {"name": "HoneyDB",                        "type": "honeypot",   "free": True,  "url": "https://honeydb.io/api/"},
    "firehol":          {"name": "FireHOL IP Lists",               "type": "ioc",        "free": True,  "url": "https://iplists.firehol.org/"},
    # Active sources we use
    "abuseipdb":        {"name": "AbuseIPDB",                          "type": "network",    "free": True,  "key": "abuseipdb"},
    "urlscan":          {"name": "URLScan.io",                         "type": "url",        "free": True,  "key": "urlscan"},
    "criminalip":       {"name": "Criminal IP",                        "type": "network",    "free": True,  "key": "criminalip"},
    "intelx":           {"name": "Intelligence X",                     "type": "osint",      "free": False, "key": "intelx"},
    "zoomeye":          {"name": "ZoomEye",                            "type": "network",    "free": True,  "key": "zoomeye"},
    "github":           {"name": "GitHub",                             "type": "code",       "free": True,  "key": "github"},
    "bevigil":          {"name": "BeVigil (Mobile)",                   "type": "mobile",     "free": True,  "key": "bevigil"},
    "ransomware_live":  {"name": "Ransomware.live",                    "type": "ransomware", "free": True,  "url": "https://api.ransomware.live/"},
    "ransomwatch":      {"name": "RansomWatch",                        "type": "ransomware", "free": True,  "url": "https://raw.githubusercontent.com/joshhighet/ransomwatch/main/posts.json"},
    "epss":             {"name": "EPSS (FIRST.org)",                   "type": "vuln",       "free": True,  "url": "https://api.first.org/data/v1/epss"},
    "sigmahq":          {"name": "SigmaHQ",                            "type": "detection",  "free": True,  "url": "https://github.com/SigmaHQ/sigma"},
    "spiderfoot":       {"name": "SpiderFoot OSINT",                   "type": "osint",      "free": True,  "url": "http://127.0.0.1:5001"},
    "telegram":         {"name": "Telegram Threat Channels",           "type": "social",     "free": True,  "key": "telegram"},
    "bluesky":          {"name": "Bluesky Social",                     "type": "social",     "free": True,  "key": "bsky"},
    "mastodon":         {"name": "Mastodon (infosec.exchange)",        "type": "social",     "free": True,  "key": "mastodon"},
    "groq":             {"name": "Groq AI (Llama-3.3-70B)",            "type": "ai",         "free": True,  "key": "groq"},
    "gemini":           {"name": "Google Gemini",                      "type": "ai",         "free": True,  "key": "gemini"},
    "mistral":          {"name": "Mistral AI",                         "type": "ai",         "free": True,  "key": "mistral"},
    "openrouter":       {"name": "OpenRouter",                         "type": "ai",         "free": True,  "key": "openrouter"},
    "cohere":           {"name": "Cohere AI",                          "type": "ai",         "free": True,  "key": "cohere"},
    "hackertarget":     {"name": "HackerTarget",                       "type": "network",    "free": True,  "url": "https://api.hackertarget.com/"},
    "internetdb":       {"name": "InternetDB (Shodan Free)",           "type": "network",    "free": True,  "url": "https://internetdb.shodan.io/"},
    "google_safe":      {"name": "Google Safe Browsing",               "type": "url",        "free": True,  "key": "google_safebrowsing"},
    "anyrun":           {"name": "ANY.RUN Sandbox",                    "type": "sandbox",    "free": True,  "key": "anyrun"},
    "certspotter":      {"name": "CertSpotter",                        "type": "ssl",        "free": True,  "url": "https://api.certspotter.com/"},
    "crtsh":            {"name": "crt.sh Certificate Search",          "type": "ssl",        "free": True,  "url": "https://crt.sh/"},
}

MITRE_TACTICS = [
    "Reconnaissance", "Resource Development", "Initial Access", "Execution",
    "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access",
    "Discovery", "Lateral Movement", "Collection", "Command and Control",
    "Exfiltration", "Impact"
]

# ─── DATABASE ─────────────────────────────────────────────────────────────────
def get_db():
    conn = sqlite3.connect(str(DB_PATH), timeout=60)
    conn.execute('PRAGMA busy_timeout=60000')
    conn.execute('PRAGMA journal_mode=WAL')
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    c = conn.cursor()
    c.executescript("""
        CREATE TABLE IF NOT EXISTS iocs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            value TEXT NOT NULL,
            type TEXT NOT NULL,
            source TEXT,
            confidence INTEGER DEFAULT 50,
            first_seen TEXT,
            last_seen TEXT,
            tags TEXT,
            threat_actor TEXT,
            campaign TEXT,
            mitre_techniques TEXT,
            raw_data TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS threat_actors (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            aliases TEXT,
            motivation TEXT,
            origin TEXT,
            sectors TEXT,
            ttps TEXT,
            campaigns TEXT,
            source TEXT,
            first_seen TEXT,
            last_seen TEXT,
            description TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS campaigns (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            actor TEXT,
            start_date TEXT,
            end_date TEXT,
            sectors TEXT,
            regions TEXT,
            malware TEXT,
            ttps TEXT,
            iocs TEXT,
            description TEXT,
            source TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS vulnerabilities (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            cve_id TEXT,
            title TEXT,
            description TEXT,
            severity TEXT,
            cvss_score REAL,
            affected_products TEXT,
            exploit_available INTEGER DEFAULT 0,
            patch_available INTEGER DEFAULT 0,
            in_wild INTEGER DEFAULT 0,
            published TEXT,
            source TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS predictions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            prediction_type TEXT,
            confidence INTEGER,
            target_sectors TEXT,
            target_regions TEXT,
            predicted_ttps TEXT,
            predicted_iocs TEXT,
            reasoning TEXT,
            based_on_sources TEXT,
            date_range_start TEXT,
            date_range_end TEXT,
            generated_at TEXT DEFAULT CURRENT_TIMESTAMP,
            ai_model TEXT DEFAULT 'claude-sonnet-4-20250514'
        );

        CREATE TABLE IF NOT EXISTS reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            report_type TEXT,
            content TEXT,
            summary TEXT,
            tags TEXT,
            severity TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS blog_posts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            slug TEXT,
            content TEXT,
            summary TEXT,
            tags TEXT,
            category TEXT,
            source_data TEXT,
            published INTEGER DEFAULT 1,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS news_feed (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            url TEXT,
            summary TEXT,
            source TEXT,
            published TEXT,
            tags TEXT,
            fetched_at TEXT DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS monitor_alerts (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            org_name        TEXT,
            ioc_value       TEXT,
            ioc_type        TEXT,
            ioc_source      TEXT,
            match_type      TEXT,
            severity        TEXT,
            malware_family  TEXT,
            description     TEXT,
            notified        INTEGER DEFAULT 0,
            created_at      TEXT DEFAULT (datetime('now'))
        );
        CREATE INDEX IF NOT EXISTS idx_alerts_org ON monitor_alerts(org_name);
        CREATE INDEX IF NOT EXISTS idx_alerts_notified ON monitor_alerts(notified);

        CREATE TABLE IF NOT EXISTS mitre_techniques (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            technique_id    TEXT UNIQUE,
            name            TEXT,
            description     TEXT,
            tactic          TEXT,
            platforms       TEXT,
            detection       TEXT,
            data_sources    TEXT,
            defense_bypassed TEXT,
            is_subtechnique INTEGER DEFAULT 0,
            parent_id       TEXT,
            url             TEXT,
            created_at      TEXT DEFAULT (datetime('now')),
            updated_at      TEXT DEFAULT (datetime('now'))
        );
        CREATE INDEX IF NOT EXISTS idx_mitre_tactic ON mitre_techniques(tactic);

        CREATE TABLE IF NOT EXISTS feed_cache (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source TEXT NOT NULL,
            data TEXT,
            fetched_at TEXT DEFAULT CURRENT_TIMESTAMP
        );

        CREATE INDEX IF NOT EXISTS idx_iocs_value ON iocs(value);
        CREATE INDEX IF NOT EXISTS idx_iocs_type ON iocs(type);
        CREATE INDEX IF NOT EXISTS idx_cve ON vulnerabilities(cve_id);
    """)
    conn.commit()
    conn.close()

def hash_ioc(value):
    return hashlib.md5(value.encode()).hexdigest()
