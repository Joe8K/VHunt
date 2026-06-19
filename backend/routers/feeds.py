"""V Hunt Feeds Router"""
from fastapi import APIRouter
import aiosqlite, json
from datetime import datetime
from core.config import settings

router = APIRouter()

SOURCES = [
    {"name":"MalwareBazaar","category":"malware","status":"ok","url":"https://bazaar.abuse.ch"},
    {"name":"VirusTotal","category":"malware","status":"ok","url":"https://virustotal.com"},
    {"name":"Hybrid Analysis","category":"malware","status":"ok","url":"https://hybrid-analysis.com"},
    {"name":"AnyRun","category":"malware","status":"limited","url":"https://any.run"},
    {"name":"Malpedia","category":"malware","status":"ok","url":"https://malpedia.caad.fkie.fraunhofer.de"},
    {"name":"VX Vault","category":"malware","status":"ok","url":"http://vxvault.net"},
    {"name":"VirusShare","category":"malware","status":"limited","url":"https://virusshare.com"},
    {"name":"Feodo Tracker","category":"malware","status":"ok","url":"https://feodotracker.abuse.ch"},
    {"name":"URLHaus","category":"feeds","status":"ok","url":"https://urlhaus.abuse.ch"},
    {"name":"ThreatFox","category":"feeds","status":"ok","url":"https://threatfox.abuse.ch"},
    {"name":"AlienVault OTX","category":"feeds","status":"ok","url":"https://otx.alienvault.com"},
    {"name":"Pulsedive","category":"feeds","status":"ok","url":"https://pulsedive.com"},
    {"name":"IBM X-Force","category":"feeds","status":"ok","url":"https://exchange.xforce.ibmcloud.com"},
    {"name":"GreyNoise","category":"feeds","status":"ok","url":"https://greynoise.io"},
    {"name":"FireHOL","category":"feeds","status":"ok","url":"https://iplists.firehol.org"},
    {"name":"HoneyDB","category":"feeds","status":"ok","url":"https://honeydb.io"},
    {"name":"Project Honey Pot","category":"feeds","status":"ok","url":"https://projecthoneypot.org"},
    {"name":"ThreatMiner","category":"feeds","status":"ok","url":"https://threatminer.org"},
    {"name":"ThreatCrowd","category":"feeds","status":"limited","url":"https://threatcrowd.org"},
    {"name":"Shadowserver","category":"feeds","status":"ok","url":"https://shadowserver.org"},
    {"name":"Team Cymru","category":"feeds","status":"ok","url":"https://cymru.com"},
    {"name":"SSLBL","category":"feeds","status":"ok","url":"https://sslbl.abuse.ch"},
    {"name":"PhishTank","category":"feeds","status":"ok","url":"https://phishtank.org"},
    {"name":"PhishStats","category":"feeds","status":"ok","url":"https://phishstats.info"},
    {"name":"OpenPhish","category":"feeds","status":"limited","url":"https://openphish.com"},
    {"name":"NVD / NIST","category":"exploit","status":"ok","url":"https://nvd.nist.gov"},
    {"name":"CVE / MITRE","category":"exploit","status":"ok","url":"https://cve.mitre.org"},
    {"name":"OSV Google","category":"exploit","status":"ok","url":"https://osv.dev"},
    {"name":"ExploitDB","category":"exploit","status":"ok","url":"https://exploit-db.com"},
    {"name":"Vulners","category":"exploit","status":"ok","url":"https://vulners.com"},
    {"name":"CISA KEV","category":"exploit","status":"ok","url":"https://cisa.gov/known-exploited-vulnerabilities"},
    {"name":"PacketStorm","category":"exploit","status":"ok","url":"https://packetstormsecurity.com"},
    {"name":"CERT-In","category":"exploit","status":"ok","url":"https://cert-in.org.in"},
    {"name":"US-CERT","category":"exploit","status":"ok","url":"https://cisa.gov"},
    {"name":"MITRE ATT&CK","category":"platform","status":"ok","url":"https://attack.mitre.org"},
    {"name":"MITRE CAPEC","category":"platform","status":"ok","url":"https://capec.mitre.org"},
    {"name":"MISP","category":"platform","status":"ok","url":"https://misp-project.org"},
    {"name":"OpenCTI","category":"platform","status":"ok","url":"https://opencti.io"},
    {"name":"IntelMQ","category":"platform","status":"ok","url":"https://github.com/certtools/intelmq"},
    {"name":"Yeti Platform","category":"platform","status":"ok","url":"https://yeti-platform.io"},
    {"name":"Maltrail","category":"platform","status":"ok","url":"https://github.com/stamparm/maltrail"},
    {"name":"RiskIQ PassiveTotal","category":"platform","status":"limited","url":"https://community.riskiq.com"},
    {"name":"Shodan","category":"platform","status":"ok","url":"https://shodan.io"},
    {"name":"Censys","category":"platform","status":"ok","url":"https://censys.io"},
    {"name":"OPSWAT MetaDefender","category":"platform","status":"ok","url":"https://metadefender.opswat.com"},
    {"name":"Ahmia (Tor)","category":"darkweb","status":"limited","url":"https://ahmia.fi"},
    {"name":"dark.fail","category":"darkweb","status":"limited","url":"https://dark.fail"},
    {"name":"Tor66","category":"darkweb","status":"offline","url":""},
    {"name":"OnionScan","category":"darkweb","status":"limited","url":"https://github.com/s-rah/onionscan"},
    {"name":"TorBot","category":"darkweb","status":"limited","url":"https://github.com/DedSecInside/TorBot"},
    {"name":"Onion Investigator","category":"darkweb","status":"limited","url":""},
    {"name":"BleepingComputer","category":"news","status":"ok","url":"https://bleepingcomputer.com"},
    {"name":"The Hacker News","category":"news","status":"ok","url":"https://thehackernews.com"},
    {"name":"Krebs on Security","category":"news","status":"ok","url":"https://krebsonsecurity.com"},
    {"name":"Dark Reading","category":"news","status":"ok","url":"https://darkreading.com"},
    {"name":"The Record","category":"news","status":"ok","url":"https://therecord.media"},
    {"name":"Cisco Talos","category":"news","status":"ok","url":"https://talosintelligence.com"},
    {"name":"Unit 42 (Palo Alto)","category":"news","status":"ok","url":"https://unit42.paloaltonetworks.com"},
    {"name":"Mandiant Blog","category":"news","status":"ok","url":"https://mandiant.com/resources"},
    {"name":"CrowdStrike Blog","category":"news","status":"ok","url":"https://crowdstrike.com/blog"},
    {"name":"Kaspersky SecureList","category":"news","status":"ok","url":"https://securelist.com"},
    {"name":"Google Project Zero","category":"news","status":"ok","url":"https://googleprojectzero.blogspot.com"},
]

@router.get("/sources")
async def get_sources(category: str = None):
    if category:
        return [s for s in SOURCES if s["category"] == category]
    return SOURCES

@router.get("/live")
async def live_feed(limit: int = 50):
    async with aiosqlite.connect(settings.DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        cur = await db.execute(
            "SELECT * FROM feed_events ORDER BY timestamp DESC LIMIT ?", (limit,))
        rows = await cur.fetchall()
    return [dict(r) for r in rows]

@router.get("/stats")
async def feed_stats():
    online = len([s for s in SOURCES if s["status"] == "ok"])
    limited = len([s for s in SOURCES if s["status"] == "limited"])
    offline = len([s for s in SOURCES if s["status"] == "offline"])
    return {"total": len(SOURCES), "online": online, "limited": limited, "offline": offline}
