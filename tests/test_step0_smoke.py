"""Step 0 smoke tests for config defaults, backend /health, and lab target /health."""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient

ROOT_DIR = Path(__file__).resolve().parents[1]
BACKEND_DIR = ROOT_DIR / "backend"
LAB_DIR = ROOT_DIR / "vulnerable_lab_target"

if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app.core.config import Settings  # noqa: E402
from app.main import app as backend_app  # noqa: E402
from vulnerable_lab_target.app.main import app as lab_app  # noqa: E402


def _free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_for_health(url: str, timeout_sec: float = 10.0) -> httpx.Response:
    deadline = time.monotonic() + timeout_sec
    last_exc: Exception | None = None
    while time.monotonic() < deadline:
        try:
            resp = httpx.get(url, timeout=1.0)
            if resp.status_code == 200:
                return resp
        except httpx.HTTPError as exc:
            last_exc = exc
        time.sleep(0.15)
    raise AssertionError(f"Server did not become healthy at {url}: {last_exc}")


class TestStep0Smoke(unittest.TestCase):
    """Verify Step 0 runtime foundation before Phase 2/3 feature implementation."""

    def test_settings_defaults_enforce_loopback_hosts(self) -> None:
        cfg = Settings()
        self.assertEqual(cfg.app_name, "RedScope")
        self.assertEqual(cfg.host, "127.0.0.1")
        self.assertEqual(cfg.allowed_hosts, ("127.0.0.1", "localhost", "::1"))

    def test_settings_parses_environment_overrides(self) -> None:
        with patch.dict(
            os.environ,
            {
                "REDSCOPE_ENV": "staging",
                "REDSCOPE_PORT": "9000",
                "REDSCOPE_ALLOWED_HOSTS": " 127.0.0.1 , LocalHost ",
                "REDSCOPE_REQUEST_TIMEOUT_SEC": "12.5",
            },
            clear=False,
        ):
            cfg = Settings()
            self.assertEqual(cfg.environment, "staging")
            self.assertEqual(cfg.port, 9000)
            self.assertEqual(cfg.allowed_hosts, ("127.0.0.1", "localhost"))
            self.assertEqual(cfg.request_timeout_sec, 12.5)

    def test_backend_health_via_testclient(self) -> None:
        client = TestClient(backend_app)
        resp = client.get("/health")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(
            resp.json(),
            {"status": "ok", "service": "RedScope", "environment": "development"},
        )

    def test_lab_target_health_via_testclient(self) -> None:
        client = TestClient(lab_app)
        resp = client.get("/health")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json(), {"status": "ok", "mode": "isolated_lab_target"})

    def test_live_uvicorn_loopback_servers_respond(self) -> None:
        backend_port = _free_loopback_port()
        lab_port = _free_loopback_port()

        env_backend = os.environ.copy()
        env_backend["PYTHONPATH"] = str(BACKEND_DIR)
        env_lab = os.environ.copy()
        env_lab["PYTHONPATH"] = str(LAB_DIR)

        proc_backend = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "app.main:app",
                "--host",
                "127.0.0.1",
                "--port",
                str(backend_port),
            ],
            cwd=str(BACKEND_DIR),
            env=env_backend,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        proc_lab = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "app.main:app",
                "--host",
                "127.0.0.1",
                "--port",
                str(lab_port),
            ],
            cwd=str(LAB_DIR),
            env=env_lab,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        try:
            b_resp = _wait_for_health(f"http://127.0.0.1:{backend_port}/health")
            l_resp = _wait_for_health(f"http://127.0.0.1:{lab_port}/health")
            self.assertEqual(b_resp.json()["service"], "RedScope")
            self.assertEqual(l_resp.json()["mode"], "isolated_lab_target")
        finally:
            for proc in (proc_backend, proc_lab):
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()


if __name__ == "__main__":
    unittest.main()
