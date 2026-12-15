"""Localhost-only synthetic lab target for RedScope live demos and tests."""

from __future__ import annotations

from fastapi import FastAPI


def create_lab_app() -> FastAPI:
    """Create the isolated local lab target FastAPI application.

    Run strictly on loopback:
        uvicorn app.main:app --host 127.0.0.1 --port 8001
    """
    lab = FastAPI(
        title="RedScope Vulnerable Lab Target",
        version="0.1.0",
        description="Safe, synthetic misconfiguration sandbox for offline RedScope demos.",
    )

    @lab.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "mode": "isolated_lab_target"}

    return lab


app = create_lab_app()
