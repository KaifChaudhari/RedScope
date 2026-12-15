"""Unit and security boundary tests for backend.app.core.target_guard."""

from __future__ import annotations

import socket
import sys
import unittest
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.core.target_guard import (  # noqa: E402
    TargetValidationError,
    validate_redirect_url,
    validate_target_url,
)


def _fake_resolver(ip: str):
    """Build a deterministic stub matching socket.getaddrinfo return shape."""
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET

    def _resolve(host: str, port: int, type: int = 0):
        return [(family, socket.SOCK_STREAM, 6, "", (ip, port))]

    return _resolve


class TestTargetGuard(unittest.TestCase):
    """Verify strict loopback-only, anti-rebinding, and anti-redirect enforcement."""

    def test_allows_loopback_ipv4_with_port(self) -> None:
        result = validate_target_url("http://127.0.0.1:8001/health")
        self.assertEqual(result.scheme, "http")
        self.assertEqual(result.hostname, "127.0.0.1")
        self.assertEqual(result.port, 8001)
        self.assertEqual(result.normalized_url, "http://127.0.0.1:8001/health")
        self.assertIn("127.0.0.1", result.resolved_ips)

    def test_allows_localhost_case_insensitive(self) -> None:
        result = validate_target_url("HTTPS://LocalHost./api/v1")
        self.assertEqual(result.scheme, "https")
        self.assertEqual(result.hostname, "localhost")
        self.assertEqual(result.port, 443)
        self.assertEqual(result.normalized_url, "https://localhost/api/v1")
        self.assertTrue(len(result.resolved_ips) >= 1)

    def test_allows_ipv6_loopback(self) -> None:
        result = validate_target_url("http://[::1]:8001")
        self.assertEqual(result.hostname, "::1")
        self.assertEqual(result.port, 8001)
        self.assertEqual(result.normalized_url, "http://[::1]:8001/")
        self.assertIn("::1", result.resolved_ips)

    def test_blocks_external_domain(self) -> None:
        with self.assertRaises(TargetValidationError):
            validate_target_url("https://example.com")

    def test_blocks_public_ip(self) -> None:
        with self.assertRaises(TargetValidationError):
            validate_target_url("http://8.8.8.8:80")

    def test_blocks_non_loopback_private_lan_ip(self) -> None:
        for private_url in (
            "http://192.168.1.10:8080",
            "http://10.0.0.5",
            "http://172.16.0.1",
            "http://169.254.169.254/latest/meta-data/",
            "http://0.0.0.0:8000",
            "http://[::ffff:169.254.169.254]/",
        ):
            with self.subTest(url=private_url):
                with self.assertRaises(TargetValidationError):
                    validate_target_url(private_url)

    def test_blocks_disallowed_schemes(self) -> None:
        for bad_url in ("ftp://localhost/file", "file:///etc/passwd", "javascript:alert(1)", "localhost:8001"):
            with self.subTest(url=bad_url):
                with self.assertRaises(TargetValidationError):
                    validate_target_url(bad_url)

    def test_blocks_embedded_credentials_and_backslashes(self) -> None:
        for spoof_url in (
            "http://localhost@evil.com/",
            "http://user:pass@127.0.0.1:8001/",
            "http://127.0.0.1\\@evil.com/",
        ):
            with self.subTest(url=spoof_url):
                with self.assertRaises(TargetValidationError):
                    validate_target_url(spoof_url)

    def test_blocks_empty_whitespace_or_bad_ports(self) -> None:
        for bad_input in ("", "   ", "http://127.0.0.1:8001 /test", "http://127.0.0.1:0", "http://127.0.0.1:70000"):
            with self.subTest(raw=bad_input):
                with self.assertRaises(TargetValidationError):
                    validate_target_url(bad_input)

    def test_custom_allowlist_cannot_expand_beyond_loopback(self) -> None:
        with self.assertRaises(TargetValidationError):
            validate_target_url("https://example.com", allowed_hosts=("example.com",))

    def test_blocks_dns_rebinding_to_non_loopback_ips(self) -> None:
        for evil_ip in ("93.184.216.34", "169.254.169.254", "192.168.1.50", "::ffff:10.0.0.1"):
            with self.subTest(resolved_ip=evil_ip):
                with self.assertRaises(TargetValidationError):
                    validate_target_url(
                        "http://localhost:8001/",
                        verify_dns=True,
                        resolver=_fake_resolver(evil_ip),
                    )

    def test_blocks_dns_resolution_failure_fail_closed(self) -> None:
        def _failing_resolver(*_args, **_kwargs):
            raise socket.gaierror("DNS lookup failed")

        with self.assertRaises(TargetValidationError):
            validate_target_url("http://localhost:8001/", verify_dns=True, resolver=_failing_resolver)

    def test_allows_relative_and_loopback_redirects(self) -> None:
        rel = validate_redirect_url("http://127.0.0.1:8001/login", "/dashboard?ok=1")
        self.assertEqual(rel.normalized_url, "http://127.0.0.1:8001/dashboard?ok=1")

        same_loopback = validate_redirect_url("http://127.0.0.1:8001/", "http://localhost:8001/docs")
        self.assertEqual(same_loopback.normalized_url, "http://localhost:8001/docs")

    def test_blocks_redirects_outside_loopback(self) -> None:
        for bad_location in (
            "https://evil.example.com/phish",
            "http://169.254.169.254/latest/meta-data/",
            "//8.8.8.8/steal",
            "file:///etc/passwd",
            "",
        ):
            with self.subTest(location=bad_location):
                with self.assertRaises(TargetValidationError):
                    validate_redirect_url("http://127.0.0.1:8001/redirect", bad_location)


if __name__ == "__main__":
    unittest.main()
