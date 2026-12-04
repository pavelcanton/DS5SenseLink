"""Internal SSRF-hardened aiohttp transport with DNS-to-IP pinning (Layer 3)."""

from __future__ import annotations

import ipaddress
import math
import socket
import ssl
from dataclasses import dataclass
from typing import Any, Protocol
from urllib.parse import urlsplit

import aiohttp
from aiohttp.abc import AbstractResolver, ResolveResult
from aiohttp.resolver import DefaultResolver

_CGNAT_V4_NET = ipaddress.IPv4Network("100.64.0.0/10")
_SIXTOFOUR_RELAY_V4_NET = ipaddress.IPv4Network("192.88.99.0/24")
_ORCHID_V6_NET = ipaddress.IPv6Network("2001:20::/28")
_MAX_HTTP_URL_LENGTH: int = 2048
FORBIDDEN_HTTP_PORT: int = 3240


@dataclass(frozen=True, slots=True)
class HttpResponseData:
    """Minimal HTTP response envelope for injectable fetcher testing."""

    status: int
    headers: dict[str, str]
    body: bytes


class AsyncHttpFetcher(Protocol):
    """Injectable async HTTP transport for deterministic offline testing."""

    async def get(
        self, url: str, *, headers: dict[str, str], max_bytes: int
    ) -> HttpResponseData: ...


def _is_global_ipv4(ip: ipaddress.IPv4Address) -> bool:
    return (
        ip.is_global
        and ip not in _CGNAT_V4_NET
        and ip not in _SIXTOFOUR_RELAY_V4_NET
        and not ip.is_private
        and not ip.is_loopback
        and not ip.is_link_local
        and not ip.is_multicast
        and not ip.is_reserved
        and not ip.is_unspecified
    )


def is_global_ip_address(addr: str) -> bool:
    """Return True iff addr is a globally routable public IP (rejecting all SSRF ranges)."""
    if not isinstance(addr, str) or not addr or "%" in addr:
        return False
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv4Address):
        return _is_global_ipv4(ip)
    if ip.ipv4_mapped is not None:
        return _is_global_ipv4(ip.ipv4_mapped)
    if ip.sixtofour is not None:
        return ip.is_global and _is_global_ipv4(ip.sixtofour)
    if ip.teredo is not None:
        return ip.is_global and _is_global_ipv4(ip.teredo[0]) and _is_global_ipv4(ip.teredo[1])
    return (
        ip.is_global
        and ip not in _ORCHID_V6_NET
        and not ip.is_site_local
        and not ip.is_private
        and not ip.is_loopback
        and not ip.is_link_local
        and not ip.is_multicast
        and not ip.is_reserved
        and not ip.is_unspecified
    )


def _validate_positive_int(value: int, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{name} must be a positive integer, got {value!r}")
    return value


def _validate_positive_timeout(timeout_seconds: float) -> float:
    if (
        isinstance(timeout_seconds, bool)
        or not isinstance(timeout_seconds, (int, float))
        or not math.isfinite(timeout_seconds)
        or timeout_seconds <= 0.0
    ):
        raise ValueError(
            f"timeout_seconds must be a finite positive number, got {timeout_seconds!r}"
        )
    return float(timeout_seconds)


class _SafeIpResolver(AbstractResolver):
    """Single-resolution DNS pinning resolver rejecting any non-global IP address."""

    def __init__(self, base_resolver: AbstractResolver | None = None) -> None:
        self._owns_base = base_resolver is None
        self._base: AbstractResolver = base_resolver or DefaultResolver()

    async def resolve(
        self,
        host: str,
        port: int = 0,
        family: socket.AddressFamily = socket.AF_UNSPEC,
    ) -> list[ResolveResult]:
        if port == FORBIDDEN_HTTP_PORT:
            raise ValueError(
                f"Blocked forbidden HTTP target port {FORBIDDEN_HTTP_PORT} (RuDesktop isolation)"
            )
        results = await self._base.resolve(host, port, family)
        if not results:
            raise ValueError(f"DNS resolution returned no addresses for host {host!r}")
        for entry in results:
            if entry.get("port") == FORBIDDEN_HTTP_PORT:
                raise ValueError(
                    f"Blocked forbidden HTTP target port {FORBIDDEN_HTTP_PORT} "
                    "(RuDesktop isolation)"
                )
            resolved_ip = str(entry.get("host", ""))
            if not is_global_ip_address(resolved_ip):
                raise ValueError(f"Blocked non-global resolved IP address for host {host!r}")
        return results

    async def close(self) -> None:
        if self._owns_base:
            await self._base.close()


def _check_literal_ip_target(host: str) -> None:
    """Reject literal non-global IPs before aiohttp bypasses AbstractResolver for IP literals."""
    bare = host.split("%", 1)[0]
    try:
        ipaddress.ip_address(bare)
    except ValueError:
        return
    if not is_global_ip_address(host):
        raise ValueError(f"Blocked non-global literal IP target {host!r}")


def _has_header_ctrl(text: str) -> bool:
    return any(ch in ("\r", "\n", "\x00") or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text)


def _validate_request_url(url: str) -> str:
    if (
        not isinstance(url, str)
        or not url
        or len(url) > _MAX_HTTP_URL_LENGTH
        or url != url.strip()
        or any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in url)
    ):
        raise ValueError("Blocked malformed HTTP request URL")
    parsed = urlsplit(url)
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Blocked malformed HTTP request URL") from exc
    if port == FORBIDDEN_HTTP_PORT:
        raise ValueError(
            f"Blocked forbidden HTTP target port {FORBIDDEN_HTTP_PORT} (RuDesktop isolation)"
        )
    return url


def validate_redirect_location(loc: object) -> str:
    """Validate raw HTTP redirect Location header before urljoin normalization."""
    if (
        not isinstance(loc, str)
        or not loc
        or len(loc) > _MAX_HTTP_URL_LENGTH
        or loc != loc.strip()
        or "\\" in loc
        or any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in loc)
    ):
        raise ValueError("Blocked malformed or unsafe HTTP redirect Location header")
    return loc


def get_header_ci(headers: dict[str, str], name: str) -> str | None:
    """Case-insensitive lookup for an HTTP response header."""
    target = name.lower()
    for key, value in headers.items():
        if key.lower() == target:
            return value
    return None


def _prepare_request_headers(headers: dict[str, str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for key, val in dict(headers).items():
        if (
            not isinstance(key, str)
            or not isinstance(val, str)
            or not key
            or _has_header_ctrl(key)
            or _has_header_ctrl(val)
        ):
            raise ValueError("Blocked unsafe HTTP request header name or value")
        out[key] = val
    if not any(k.lower() == "accept-encoding" for k in out):
        out["Accept-Encoding"] = "identity"
    return out


class AiohttpSafeFetcher:
    """Production aiohttp fetcher enforcing size cap, DNS-to-IP SSRF guard & redirect control."""

    def __init__(
        self,
        *,
        timeout_seconds: float = 45.0,
        block_private_ips: bool = True,
        resolver: AbstractResolver | None = None,
    ) -> None:
        validated_timeout = _validate_positive_timeout(timeout_seconds)
        if not isinstance(block_private_ips, bool):
            raise ValueError("block_private_ips must be a bool")
        self._timeout = aiohttp.ClientTimeout(total=validated_timeout)
        self._block_private_ips = block_private_ips
        self._custom_resolver = resolver

    def _should_block_private(self, _url: str) -> bool:
        return self._block_private_ips

    def _build_connector(self, url: str, block_private: bool) -> aiohttp.TCPConnector:
        parsed = urlsplit(url)
        if parsed.port == FORBIDDEN_HTTP_PORT:
            raise ValueError(
                f"Blocked forbidden HTTP target port {FORBIDDEN_HTTP_PORT} (RuDesktop isolation)"
            )
        ssl_opt: Any = ssl.create_default_context() if parsed.scheme.lower() == "https" else False
        if block_private:
            host = parsed.hostname or ""
            _check_literal_ip_target(host)
            safe_resolver = _SafeIpResolver(self._custom_resolver)
            return aiohttp.TCPConnector(
                resolver=safe_resolver,
                ssl=ssl_opt,
                force_close=True,
                ttl_dns_cache=0,
            )
        return aiohttp.TCPConnector(
            resolver=self._custom_resolver,
            ssl=ssl_opt,
            force_close=True,
        )

    async def get(
        self, url: str, *, headers: dict[str, str], max_bytes: int
    ) -> HttpResponseData:
        _validate_positive_int(max_bytes, "max_bytes")
        _validate_request_url(url)
        req_headers = _prepare_request_headers(headers)
        block_private = self._should_block_private(url)
        connector = self._build_connector(url, block_private)
        raw_resolver = getattr(connector, "_resolver", None)
        safe_resolver = raw_resolver if isinstance(raw_resolver, _SafeIpResolver) else None
        try:
            async with (
                aiohttp.ClientSession(
                    connector=connector,
                    timeout=self._timeout,
                    trust_env=False,
                    auto_decompress=False,
                ) as session,
                session.get(url, headers=req_headers, allow_redirects=False) as resp,
            ):
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                if resp.status < 200 or resp.status >= 300:
                    return HttpResponseData(status=resp.status, headers=resp_headers, body=b"")
                content_len = resp_headers.get("content-length")
                if (
                    content_len
                    and content_len.isascii()
                    and content_len.isdigit()
                    and int(content_len) > max_bytes
                ):
                    raise ValueError(f"Download exceeded safety limit of {max_bytes} bytes")
                buf = bytearray()
                async for chunk in resp.content.iter_chunked(65_536):
                    if len(buf) + len(chunk) > max_bytes:
                        raise ValueError(f"Download exceeded safety limit of {max_bytes} bytes")
                    buf.extend(chunk)
                return HttpResponseData(status=resp.status, headers=resp_headers, body=bytes(buf))
        finally:
            if safe_resolver is not None:
                await safe_resolver.close()
