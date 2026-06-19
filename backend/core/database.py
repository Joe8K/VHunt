"""V Hunt Database - SQLite via aiosqlite"""
import aiosqlite
import logging
from core.config import settings

logger = logging.getLogger("vhunt.db")
DB = settings.DB_PATH

async def get_db():
    async with aiosqlite.connect(DB) as db:
        db.row_factory = aiosqlite.Row
        yield db

async def init_db():
    async with aiosqlite.connect(DB) as db:
        await db.executescript("""
        PRAGMA journal_mode=WAL;

        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT DEFAULT 'analyst',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_login TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS iocs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            value TEXT NOT NULL,
            type TEXT NOT NULL,
            verdict TEXT,
            severity TEXT,
            confidence INTEGER DEFAULT 0,
            threat_actor TEXT,
            country TEXT,
            asn TEXT,
            first_seen TIMESTAMP,
            last_seen TIMESTAMP,
            sources TEXT,
            mitre_techniques TEXT,
            tags TEXT,
            raw_data TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        CREATE INDEX IF NOT EXISTS idx_iocs_value ON iocs(value);
        CREATE INDEX IF NOT EXISTS idx_iocs_type ON iocs(type);
        CREATE INDEX IF NOT EXISTS idx_iocs_severity ON iocs(severity);

        CREATE TABLE IF NOT EXISTS threat_actors (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT UNIQUE NOT NULL,
            aliases TEXT,
            origin_country TEXT,
            motivation TEXT,
            active_since TEXT,
            last_activity TIMESTAMP,
            severity TEXT,
            description TEXT,
            techniques TEXT,
            ioc_count INTEGER DEFAULT 0,
            active_campaigns INTEGER DEFAULT 0,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS predictions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            sector TEXT,
            attack_vector TEXT,
            timeline TEXT,
            description TEXT,
            techniques TEXT,
            confidence INTEGER,
            seed_data TEXT,
            ai_reasoning TEXT,
            status TEXT DEFAULT 'active',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS blog_posts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            content TEXT NOT NULL,
            excerpt TEXT,
            category TEXT,
            severity TEXT,
            sources TEXT,
            ioc_count INTEGER DEFAULT 0,
            author TEXT DEFAULT 'V Hunt AI',
            published INTEGER DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS feed_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source TEXT NOT NULL,
            event_type TEXT,
            severity TEXT,
            title TEXT,
            data TEXT,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        CREATE INDEX IF NOT EXISTS idx_feed_ts ON feed_events(timestamp);

        CREATE TABLE IF NOT EXISTS reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            report_type TEXT,
            target TEXT,
            content TEXT,
            format TEXT DEFAULT 'technical',
            created_by TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        -- Default admin user (password: vhunt2025)
        INSERT OR IGNORE INTO users (username, password_hash, role)
        VALUES ('admin', '$2b$12$LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/LewdBPj/iCNPGJFpC', 'admin');

        INSERT OR IGNORE INTO users (username, password_hash, role)
        VALUES ('analyst', '$2b$12$LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/LewdBPj/iCNPGJFpC', 'analyst');
        """)
        await db.commit()
        logger.info("Database initialized successfully")

        # Seed threat actors if empty
        async with db.execute("SELECT COUNT(*) FROM threat_actors") as cur:
            count = (await cur.fetchone())[0]

        if count == 0:
            await _seed_threat_actors(db)
            await db.commit()

async def _seed_threat_actors(db):
    actors = [
        ("APT41", '["Double Dragon","Winnti","Barium","Bronze Atlas"]', "CN", "Espionage + Financial", "2012", "CRITICAL",
         "Chinese state-sponsored group conducting both espionage and financially-motivated cybercrime on behalf of the Ministry of State Security.",
         '["T1566","T1059","T1055","T1070","T1041","T1486","T1027","T1133"]', 4),
        ("Lazarus Group", '["Hidden Cobra","APT38","Zinc","Labyrinth Chollima"]', "KP", "Financial / Crypto theft", "2009", "CRITICAL",
         "North Korean state-sponsored group focused on financial gain through bank heists, cryptocurrency theft, and ransomware operations.",
         '["T1566.001","T1204","T1059.001","T1078","T1486","T1041","T1071.001"]', 6),
        ("Sandworm", '["Voodoo Bear","APT44","Electrum","Iron Viking"]', "RU", "Disruption / Sabotage", "2009", "CRITICAL",
         "Russian GRU-linked group known for destructive attacks on critical infrastructure including NotPetya, BlackEnergy, and Industroyer.",
         '["T1566","T1190","T1059","T1485","T1489","T1498","T1071"]', 3),
        ("FIN7", '["Carbon Spider","Sangria Tempest","Carbanak Group"]', "RU", "Financial Gain", "2013", "HIGH",
         "Financially-motivated threat actor targeting POS systems, restaurants, and hospitality sector through sophisticated phishing campaigns.",
         '["T1566.001","T1059.001","T1055","T1547","T1041","T1078","T1204"]', 2),
        ("Volt Typhoon", '["Bronze Silhouette","Vanguard Panda","Dev-0391"]', "CN", "Pre-positioning / Espionage", "2019", "CRITICAL",
         "Chinese state-sponsored actor focused on pre-positioning within US and allied critical infrastructure for potential future disruptive attacks.",
         '["T1078","T1133","T1190","T1059","T1036","T1070","T1016","T1049"]', 7),
        ("TA505", '["Evil Corp","Indrik Spider","Gold Drake"]', "RU", "Ransomware / Financial", "2014", "HIGH",
         "Prolific financially-motivated group responsible for Dridex, Locky, Philadelphia ransomware, and numerous large-scale phishing campaigns.",
         '["T1566","T1204","T1059","T1547","T1486","T1041","T1071"]', 1),
        ("Scattered Spider", '["UNC3944","Muddled Libra","Starfraud","Oktapus"]', "WESTERN", "Financial / Ransomware", "2022", "HIGH",
         "Western cybercriminal group specializing in social engineering, MFA bypass, and cloud identity attacks targeting large enterprises.",
         '["T1598","T1078","T1621","T1539","T1059","T1486","T1041"]', 3),
        ("Kimsuky", '["Velvet Chollima","Black Banshee","Thallium"]', "KP", "Espionage / Intelligence", "2012", "HIGH",
         "North Korean APT focused on intelligence gathering targeting South Korean think tanks, government agencies, and nuclear organizations.",
         '["T1566.001","T1598","T1059","T1078","T1041","T1071.001","T1027"]', 2),
        ("REvil", '["Sodinokibi","Gold Southfield"]', "RU", "Ransomware-as-a-Service", "2019", "HIGH",
         "Notorious RaaS group responsible for Kaseya, JBS, and Travelex attacks. Known for double-extortion and auction-based data sales.",
         '["T1190","T1059","T1486","T1490","T1041","T1078","T1021"]', 0),
        ("Turla", '["Snake","Uroburos","Waterbug","Venomous Bear"]', "RU", "Espionage", "2004", "CRITICAL",
         "Highly sophisticated Russian FSB-linked group known for Snake malware platform targeting governments, embassies, and defense contractors.",
         '["T1566","T1190","T1055","T1036","T1070","T1041","T1071","T1027"]', 2),
    ]
    for a in actors:
        await db.execute("""
            INSERT OR IGNORE INTO threat_actors
            (name, aliases, origin_country, motivation, active_since, severity, description, techniques, active_campaigns)
            VALUES (?,?,?,?,?,?,?,?,?)
        """, a)
