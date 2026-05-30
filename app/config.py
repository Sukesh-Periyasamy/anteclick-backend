"""Application configuration using pydantic-settings."""

from functools import lru_cache

from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    """Application settings loaded from environment variables and .env file."""

    # MongoDB
    mongodb_url: str
    mongodb_db_name: str = "trustshield"

    # Redis
    redis_url: str
    cache_ttl: int = 3600  # 1 hour default

    # Engine timeouts (tight for Render free tier)
    # Stage 1
    dns_timeout: float = 2.0
    ssl_timeout: float = 2.0
    whois_timeout: float = 3.0
    ip_timeout: float = 2.0
    geo_timeout: float = 2.0
    scraper_timeout: float = 3.0
    security_timeout: float = 2.0
    redirect_timeout: float = 3.0
    domain_sim_timeout: float = 1.0
    phishing_timeout: float = 1.0
    tech_timeout: float = 2.0
    # Stage 2
    reputation_timeout: float = 10.0
    ai_timeout: float = 15.0

    # External APIs (optional, for Stage 2)
    virustotal_api_key: str = ""
    ipinfo_token: str = ""
    openai_api_key: str = ""

    class Config:
        env_file = ".env"


@lru_cache()
def get_settings() -> Settings:
    """Return cached Settings instance (singleton)."""
    return Settings()
