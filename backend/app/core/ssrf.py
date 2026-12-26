"""SSRF guard for outbound connectors and webhooks."""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse

_METADATA_HOSTS = frozenset(
    {
        "169.254.169.254",
        "metadata.google.internal",
        "metadata.internal",
    }
)


def _is_loopback_host(hostname: str) -> bool:
    if hostname in {"localhost", "localhost.localdomain"}:
        return True
    try:
        return ipaddress.ip_address(hostname).is_loopback
    except ValueError:
        return False


def validate_outbound_url(
    url: str,
    *,
    allow_local_orchestrator: bool = False,
    require_https_for_remote: bool = False,
) -> str:
    """Validate an outbound URL, blocking SSRF metadata, loopback, and private targets.

    When require_https_for_remote is True, plaintext http:// is rejected for all
    non-loopback hosts and allowed on loopback only when allow_local_orchestrator is True.
    """
    parsed = urlparse(url.strip())
    if parsed.scheme not in {"http", "https"}:
        raise ValueError(f"Unsupported URL scheme: {parsed.scheme!r}")
    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise ValueError("Outbound URL must include a hostname")
    if hostname in _METADATA_HOSTS:
        raise ValueError("Blocked cloud metadata host (SSRF protection)")

    if (
        require_https_for_remote
        and parsed.scheme != "https"
        and not (allow_local_orchestrator and _is_loopback_host(hostname))
    ):
        raise ValueError("HTTPS is required when sending credentials to non-local endpoints")

    def _check_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> None:
        if ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_unspecified:
            raise ValueError(f"Blocked non-routable IP target: {ip_obj}")
        if not allow_local_orchestrator and (ip_obj.is_private or ip_obj.is_loopback):
            raise ValueError(f"Blocked private/loopback IP target: {ip_obj}")

    try:
        ip_obj = ipaddress.ip_address(hostname)
        _check_ip(ip_obj)
        return url.strip()
    except ValueError as exc:
        if "Blocked" in str(exc):
            raise

    if hostname in {"localhost", "localhost.localdomain"} and not allow_local_orchestrator:
        raise ValueError("Blocked localhost target (SSRF protection)")

    # Attempt resolution only for non-local checks without failing on synthetic hostnames
    if not allow_local_orchestrator:
        try:
            infos = socket.getaddrinfo(hostname, parsed.port or 443, type=socket.SOCK_STREAM)
            for info in infos:
                raw_ip = info[4][0]
                if isinstance(raw_ip, str):
                    _check_ip(ipaddress.ip_address(raw_ip))
        except socket.gaierror:
            pass

    return url.strip()
