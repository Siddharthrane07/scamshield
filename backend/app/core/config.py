from functools import lru_cache
from urllib.parse import quote_plus
from pydantic_settings import BaseSettings, SettingsConfigDict
from typing import Optional


class Settings(BaseSettings):
    APP_NAME: str = "ScamShield AI"
    APP_VERSION: str = "1.0.0"
    DEBUG: bool = False

    POSTGRES_HOST: str
    POSTGRES_PORT: int
    POSTGRES_DB: str
    POSTGRES_USER: str
    POSTGRES_PASSWORD: str

    VIRUSTOTAL_API_KEY: str
    WHOISXML_API_KEY: str

    AWS_REGION: Optional[str] = None
    AWS_CLUSTER_NAME: Optional[str] = None

    SANDBOX_TIMEOUT_SECONDS: int = 30
    CACHE_TTL_HOURS: int = 24

    # Track C Local Docker Sandbox (Zero-AWS)
    TRACK_C_DOCKER_IMAGE: str = "scamshield-browser-test:latest"
    TRACK_C_DOCKER_NETWORK: str = "scamshield_browser_internal"
    TRACK_C_PROXY_SERVER: str = "http://proxy:8080"
    TRACK_C_MAX_CONCURRENT_SCANS: int = 3
    TRACK_C_MAX_URLS_PER_SCAN: int = 3
    TRACK_C_SCREENSHOT_ENABLED: bool = False
    TRACK_C_CONTAINER_CPUS: str = "2.0"
    TRACK_C_CONTAINER_MEMORY: str = "2g"
    TRACK_C_CONTAINER_PIDS_LIMIT: int = 256

    @property
    def postgres_url(self) -> str:
        # URL-encode the password to safely handle special characters like '@'
        encoded_password = quote_plus(self.POSTGRES_PASSWORD)
        return f"postgresql+asyncpg://{self.POSTGRES_USER}:{encoded_password}@{self.POSTGRES_HOST}:{self.POSTGRES_PORT}/{self.POSTGRES_DB}"

    @property
    def sqlite_url(self) -> str:
        return "sqlite+aiosqlite:///./scamshield.db"

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore"
    )


@lru_cache
def get_settings() -> Settings:
    return Settings()

