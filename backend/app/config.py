import os
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()
load_dotenv(Path(__file__).resolve().parents[2] / ".env")

class Settings:
    PROJECT_NAME: str = "Security Assistance"
    PROJECT_DESCRIPTION: str = "AI-Powered Security Assistance Platform for Vulnerability Assessment and Asset Intelligence"
    VERSION: str = "1.0.0"
    
    MONGO_URI: str = os.getenv("MONGO_URI", "mongodb://localhost:27017/")
    MONGO_DB_NAME: str = os.getenv("MONGO_DB_NAME", "trustgrid_ai")
    
    # Nmap executable path default or auto-detection
    NMAP_PATH: str = os.getenv("NMAP_PATH", r"C:\Program Files (x86)\Nmap\nmap.exe")
    
    # Security & Auth Settings
    JWT_SECRET_KEY: str = os.getenv("JWT_SECRET_KEY", "security-assistance-enterprise-secret-key-2026-super-secure")
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", str(60 * 24)))
    AGENT_REGISTRATION_KEY: str | None = os.getenv("AGENT_REGISTRATION_KEY")
    NVD_API_KEY: str | None = os.getenv("NVD_API_KEY")
    CISA_KEV_API_KEY: str | None = os.getenv("CISA_KEV_API_KEY")
    EPSS_API_KEY: str | None = os.getenv("EPSS_API_KEY")
    ALLOWED_ORIGINS: list[str] = [
        origin.strip()
        for origin in os.getenv(
            "ALLOWED_ORIGINS",
            "http://localhost:3000,http://localhost:5173,http://localhost,http://127.0.0.1",
        ).split(",")
        if origin.strip()
    ]

    # Threat intelligence provider settings
    INTEL_REQUEST_TIMEOUT: int = int(os.getenv("INTEL_REQUEST_TIMEOUT", "10"))
    INTEL_CACHE_MAX_ENTRIES: int = int(os.getenv("INTEL_CACHE_MAX_ENTRIES", "512"))
    ALLOW_SYNTHETIC_FALLBACK: bool = os.getenv("ALLOW_SYNTHETIC_FALLBACK", "True").lower() in {"1", "true", "yes"}

settings = Settings()

