"""V Hunt Configuration"""
import os
from pathlib import Path
from dotenv import load_dotenv

load_dotenv(Path(__file__).parent.parent.parent / ".env")

class Settings:
    HOST: str = os.getenv("HOST", "0.0.0.0")
    PORT: int = int(os.getenv("PORT", "8000"))
    DEBUG: bool = os.getenv("DEBUG", "false").lower() == "true"
    SECRET_KEY: str = os.getenv("SECRET_KEY", "vhunt-secret-change-in-production")
    DB_PATH: str = os.getenv("DB_PATH", "vhunt.db")

    # AI Backends — add whichever you have (all optional)
    ANTHROPIC_API_KEY: str = os.getenv("ANTHROPIC_API_KEY", "")   # paid
    GROQ_API_KEY: str = os.getenv("GROQ_API_KEY", "")             # free
    OPENROUTER_API_KEY: str = os.getenv("OPENROUTER_API_KEY", "") # free
    OLLAMA_URL: str = os.getenv("OLLAMA_URL", "http://localhost:11434")  # local
    OLLAMA_MODEL: str = os.getenv("OLLAMA_MODEL", "llama3.2")     # local model

    CLAUDE_MODEL: str = "claude-sonnet-4-20250514"

    # Threat Intel APIs (all optional — free sources work without keys)
    VIRUSTOTAL_API_KEY: str = os.getenv("VIRUSTOTAL_API_KEY", "")
    OTX_API_KEY: str = os.getenv("OTX_API_KEY", "")
    SHODAN_API_KEY: str = os.getenv("SHODAN_API_KEY", "")
    GREYNOISE_API_KEY: str = os.getenv("GREYNOISE_API_KEY", "")
    HYBRID_ANALYSIS_API_KEY: str = os.getenv("HYBRID_ANALYSIS_API_KEY", "")
    XFORCE_API_KEY: str = os.getenv("XFORCE_API_KEY", "")
    XFORCE_API_PASSWORD: str = os.getenv("XFORCE_API_PASSWORD", "")
    PULSEDIVE_API_KEY: str = os.getenv("PULSEDIVE_API_KEY", "")
    THREATFOX_API_KEY: str = os.getenv("THREATFOX_API_KEY", "")
    URLSCAN_API_KEY: str = os.getenv("URLSCAN_API_KEY", "")
    CENSYS_API_ID: str = os.getenv("CENSYS_API_ID", "")
    CENSYS_API_SECRET: str = os.getenv("CENSYS_API_SECRET", "")
    FEED_INTERVAL: int = int(os.getenv("FEED_INTERVAL", "300"))

settings = Settings()
