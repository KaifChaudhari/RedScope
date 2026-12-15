"""RedScope FastAPI application entrypoint."""

from __future__ import annotations

from fastapi import FastAPI

from app.core.config import settings


def create_app() -> FastAPI:
    """Create and configure the RedScope FastAPI application instance."""
    application = FastAPI(
        title="RedScope Security Audit API",
        version="0.1.0",
        description=(
            "Automated Web & API Attack-Surface Scanner and Security Audit Platform "
            "(strictly restricted to local lab targets)."
        ),
    )

    @application.get("/health", tags=["system"])
    def health_check() -> dict[str, str]:
        return {
            "status": "ok",
            "service": settings.app_name,
            "environment": settings.environment,
        }

    return application


app = create_app()
