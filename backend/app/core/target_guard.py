"""Ethical scan target validation enforcing loopback-only boundaries."""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin, urlsplit, urlunsplit

DEFAULT_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})
ALLOWED_SCHEMES: frozenset[str] = frozenset({"http", "https"})

ResolverFn = Callable[..., Sequence[tuple[Any, ...]]]


class TargetValidationError(ValueError):
    """Raised when a scan target violates RedScope's ethical allowlist."""


@dataclass(frozen=True)
class ValidatedTarget:
    """Normalized, safety-verified target representation."""

    normalized_url: str
    scheme: str
    hostname: str
    port: int
    resolved_ips: tuple[str, ...] = ()


def _unwrap_ip(raw_ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Parse an IP string (stripping optional IPv6 zone IDs) and unwrap IPv4-mapped IPv6."""
    cleaned = raw_ip.split("%", 1)[0]
    ip_obj = ipaddress.ip_address(cleaned)
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return ip_obj.ipv4_mapped
    return ip_obj


def _validate_loopback_ip_literal(hostname: str) -> None:
    """Reject non-loopback IP literals before allowlist evaluation."""
    try:
        ip_obj = _unwrap_ip(hostname)
    except ValueError:
        return

    if not ip_obj.is_loopback:
        raise TargetValidationError(
            f"Blocked non-loopback IP target '{hostname}'. Only loopback lab targets are permitted."
        )


def verify_resolved_loopback(
    hostname: str,
    port: int,
    *,
    resolver: ResolverFn = socket.getaddrinfo,
) -> tuple[str, ...]:
    """Verify every DNS-resolved IP for hostname is strictly loopback (anti-DNS-rebinding).

    Args:
        hostname: Normalized target hostname or IP literal.
        port: Validated TCP port (1-65535).
        resolver: Address resolution callable matching ``socket.getaddrinfo`` signature.

    Returns:
        Deduplicated tuple of resolved loopback IP strings in resolution order.

    Raises:
        TargetValidationError: If resolution fails, yields no addresses, or returns
            any non-loopback address.
    """
    try:
        addr_infos = resolver(hostname, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise TargetValidationError(
            f"Failed to resolve target host '{hostname}': {exc}"
        ) from exc

    if not addr_infos:
        raise TargetValidationError(f"Target host '{hostname}' resolved to zero addresses.")

    verified: list[str] = []
    for entry in addr_infos:
        sockaddr = entry[4]
        raw_ip = str(sockaddr[0])
        try:
            ip_obj = _unwrap_ip(raw_ip)
        except ValueError as exc:
            raise TargetValidationError(
                f"Target host '{hostname}' resolved to unparseable IP '{raw_ip}'."
            ) from exc

        if not ip_obj.is_loopback:
            raise TargetValidationError(
                f"Blocked DNS resolution for '{hostname}' -> '{raw_ip}'. "
                "All resolved addresses must be loopback."
            )
        if str(ip_obj) not in verified:
            verified.append(str(ip_obj))

    return tuple(verified)


def validate_target_url(
    raw_url: str,
    *,
    allowed_hosts: frozenset[str] | tuple[str, ...] | None = None,
    verify_dns: bool = True,
    resolver: ResolverFn = socket.getaddrinfo,
) -> ValidatedTarget:
    """Validate and normalize a target URL against RedScope's loopback allowlist.

    Args:
        raw_url: User-supplied target base URL (for example, http://127.0.0.1:8001).
        allowed_hosts: Optional override of permitted loopback hostnames.
        verify_dns: When True, verify resolved DNS addresses are strictly loopback.
        resolver: Address resolution callable used when ``verify_dns`` is True.

    Returns:
        ValidatedTarget containing canonical scheme, hostname, port, normalized URL,
        and resolved loopback IPs.

    Raises:
        TargetValidationError: If the URL is malformed, uses a disallowed scheme,
            contains embedded credentials/backslashes, points outside permitted
            loopback hosts, or resolves to any non-loopback IP.
    """
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise TargetValidationError("Target URL must be a non-empty string.")

    cleaned = raw_url.strip()
    if any(ch.isspace() for ch in cleaned):
        raise TargetValidationError("Target URL must not contain whitespace.")
    if "\\" in cleaned:
        raise TargetValidationError("Target URL must not contain backslash characters.")

    try:
        parsed = urlsplit(cleaned)
    except ValueError as exc:
        raise TargetValidationError(f"Malformed target URL: {exc}") from exc

    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise TargetValidationError(
            f"Unsupported URL scheme '{scheme or '<missing>'}'. Only http and https are allowed."
        )

    if parsed.username is not None or parsed.password is not None:
        raise TargetValidationError("Target URL must not include embedded credentials.")

    if not parsed.hostname:
        raise TargetValidationError("Target URL is missing a valid hostname.")

    hostname = parsed.hostname.lower().rstrip(".")
    try:
        port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise TargetValidationError(f"Invalid port in target URL: {exc}") from exc

    if not (1 <= port <= 65535):
        raise TargetValidationError(f"Port {port} is outside the valid 1-65535 range.")

    _validate_loopback_ip_literal(hostname)

    permitted = frozenset(h.lower().rstrip(".") for h in (allowed_hosts or DEFAULT_LOOPBACK_HOSTS))
    effective_allowlist = permitted & DEFAULT_LOOPBACK_HOSTS
    if not effective_allowlist:
        raise TargetValidationError("No valid loopback hostnames configured in allowlist.")

    if hostname not in effective_allowlist:
        raise TargetValidationError(
            f"Blocked target host '{hostname}'. RedScope restricts scanning to loopback hosts only "
            f"({', '.join(sorted(effective_allowlist))})."
        )

    resolved_ips = verify_resolved_loopback(hostname, port, resolver=resolver) if verify_dns else ()

    netloc_host = f"[{hostname}]" if ":" in hostname else hostname
    default_port = 443 if scheme == "https" else 80
    netloc = netloc_host if port == default_port else f"{netloc_host}:{port}"
    path = parsed.path or "/"
    normalized = urlunsplit((scheme, netloc, path, parsed.query, ""))

    return ValidatedTarget(
        normalized_url=normalized,
        scheme=scheme,
        hostname=hostname,
        port=port,
        resolved_ips=resolved_ips,
    )


def validate_redirect_url(
    base_url: str,
    location: str,
    *,
    allowed_hosts: frozenset[str] | tuple[str, ...] | None = None,
    verify_dns: bool = True,
    resolver: ResolverFn = socket.getaddrinfo,
) -> ValidatedTarget:
    """Resolve and validate an HTTP redirect Location header against loopback policy."""
    if not isinstance(location, str) or not location.strip():
        raise TargetValidationError("Redirect Location header must be a non-empty string.")

    base_target = validate_target_url(
        base_url,
        allowed_hosts=allowed_hosts,
        verify_dns=verify_dns,
        resolver=resolver,
    )
    resolved_location = urljoin(base_target.normalized_url, location.strip())
    return validate_target_url(
        resolved_location,
        allowed_hosts=allowed_hosts,
        verify_dns=verify_dns,
        resolver=resolver,
    )
