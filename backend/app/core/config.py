"""Application configuration for RedScope."""

from __future__ import annotations

import os
from dataclasses import dataclass, field


def _parse_csv_hosts(raw: str) -> tuple[str, ...]:
    return tuple(item.strip().lower() for item in raw.split(",") if item.strip())


@dataclass(frozen=True)
class Settings:
    """Immutable runtime settings loaded from environment variables."""

    app_name: str = field(default_factory=lambda: os.getenv("REDSCOPE_APP_NAME", "RedScope"))
    environment: str = field(default_factory=lambda: os.getenv("REDSCOPE_ENV", "development"))
    host: str = field(default_factory=lambda: os.getenv("REDSCOPE_HOST", "127.0.0.1"))
    port: int = field(default_factory=lambda: int(os.getenv("REDSCOPE_PORT", "8000")))
    allowed_hosts: tuple[str, ...] = field(
        default_factory=lambda: _parse_csv_hosts(
            os.getenv("REDSCOPE_ALLOWED_HOSTS", "127.0.0.1,localhost,::1")
        )
    )
    request_timeout_sec: float = field(
        default_factory=lambda: float(os.getenv("REDSCOPE_REQUEST_TIMEOUT_SEC", "10.0"))
    )
    database_url: str = field(
        default_factory=lambda: os.getenv("REDSCOPE_DATABASE_URL", "sqlite:///./redscope_dev.db")
    )


settings = Settings()
