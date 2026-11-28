"""Curated DualSense Mod Hub catalog & strict HTTPS URL allowlist (Layer 3)."""

from __future__ import annotations

import re
from typing import Literal
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from dualsense_bridge.data import load_json_resource

ModTier = Literal["github_release", "nexusmods"]
ModTrust = Literal["verified", "community", "nexus_compliant"]
ModBridgeMode = Literal[
    "direct_hid_yield",
    "dsx_udp",
    "telemetry_companion",
    "hardware_dongle",
    "companion",
    "mod_loader",
    "game_asset",
]

ALLOWED_GITHUB_HOSTS: frozenset[str] = frozenset(
    {
        "github.com",
        "api.github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
    }
)
ALLOWED_NEXUS_API_HOSTS: frozenset[str] = frozenset({"api.nexusmods.com"})
_SAFE_MOD_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")
_SHA256_HEX_EXACT_RE = re.compile(r"^[a-fA-F0-9]{64}$")
_RFC1123_HOST_RE = re.compile(
    r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
_WIN_RESERVED_NAMES: frozenset[str] = frozenset(
    {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$"}
    | {f"COM{i}" for i in range(10)}
    | {f"LPT{i}" for i in range(10)}
    | {f"COM{sup}" for sup in ("\u00b9", "\u00b2", "\u00b3")}
    | {f"LPT{sup}" for sup in ("\u00b9", "\u00b2", "\u00b3")}
)


def is_windows_reserved_name(component: str) -> bool:
    """Return True if a path component collides with any Windows reserved DOS/device name."""
    stem = component.rstrip(" .").split(".", 1)[0].rstrip(" .").upper()
    return stem in _WIN_RESERVED_NAMES


def sanitize_mod_id(mod_id: str) -> str:
    """Validate mod identifier to prevent path traversal or Windows device-name collisions."""
    cleaned = mod_id.strip()
    if not _SAFE_MOD_ID_RE.match(cleaned) or is_windows_reserved_name(cleaned):
        raise ValueError(
            f"Invalid mod_id {mod_id!r}: must match ^[a-zA-Z0-9_-]{{1,64}}$ "
            "and not be a reserved OS name"
        )
    return cleaned


def _parse_strict_https_host(url: str) -> str:
    """Validate strict HTTPS URL syntax, authority, port and RFC 1123 hostname."""
    if not url or url != url.strip() or "\\" in url:
        raise ValueError(f"Blocked malformed download URL: {url!r}")
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in url):
        raise ValueError(f"Blocked whitespace/control characters in URL: {url!r}")
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise ValueError(f"Blocked non-HTTPS download URL: {url!r}")
    netloc = parsed.netloc
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Blocked URL containing embedded credentials")
    if not netloc or "%5c" in netloc.lower():
        raise ValueError(f"Blocked unsafe URL authority: {url!r}")
    if ":" in netloc:
        host_part, _, port_part = netloc.partition(":")
        if not port_part or not port_part.isascii() or not port_part.isdigit():
            raise ValueError(f"Blocked invalid port in URL: {url!r}")
        port = int(port_part)
        if port != 443:
            raise ValueError(f"Blocked non-standard HTTPS port {port} in URL: {url!r}")
    else:
        host_part = netloc
    host = host_part.lower()
    if not host or not _RFC1123_HOST_RE.match(host) or host.rsplit(".", 1)[-1].isdigit():
        raise ValueError(f"Blocked invalid RFC 1123 hostname {host!r} in URL: {url!r}")
    return host


def validate_download_url(
    url: str,
    *,
    allow_nexus_api: bool = False,
    allow_nexus_cdn: bool = False,
) -> str:
    """Enforce strict HTTPS-only host & port allowlist before any request or redirect hop."""
    host = _parse_strict_https_host(url)
    if host in ALLOWED_GITHUB_HOSTS:
        return url
    if allow_nexus_api and host in ALLOWED_NEXUS_API_HOSTS:
        return url
    if allow_nexus_cdn and (host == "nexus-cdn.com" or host.endswith(".nexus-cdn.com")):
        return url
    raise ValueError(f"Blocked non-allowlisted download host {host!r}")


class ModCatalogEntry(BaseModel):
    """Immutable curated mod catalog entry."""

    model_config = ConfigDict(frozen=True)

    id: str
    name: str
    tier: ModTier
    category: str
    games: list[str] = Field(default_factory=list)
    repo: str
    version: str
    license: str
    stars: int = Field(ge=0)
    trust: ModTrust
    bridge_mode: ModBridgeMode
    asset_type: str
    release_api_url: str
    page_url: str
    sha256_asset_pattern: str | None = None
    pinned_sha256: str | None = None
    requires_manual_exec: bool = False
    notes: str = ""

    @field_validator("id")
    @classmethod
    def _validate_id(cls, value: str) -> str:
        return sanitize_mod_id(value)

    @field_validator("page_url")
    @classmethod
    def _validate_page_url(cls, value: str) -> str:
        _parse_strict_https_host(value)
        return value

    @field_validator("pinned_sha256")
    @classmethod
    def _validate_pinned_sha256(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip().lower()
        if not _SHA256_HEX_EXACT_RE.match(cleaned):
            raise ValueError("pinned_sha256 must be a 64-character hexadecimal SHA-256 digest")
        return cleaned

    @model_validator(mode="after")
    def _validate_release_api_url(self) -> ModCatalogEntry:
        validate_download_url(
            self.release_api_url,
            allow_nexus_api=(self.tier == "nexusmods"),
        )
        return self


class ModCatalog:
    """Repository of curated Tier 1 GitHub Releases, synced overlays, and user mod entries."""

    def __init__(self, entries: tuple[ModCatalogEntry, ...] | None = None) -> None:
        if entries is None:
            raw: list[dict[str, object]] = load_json_resource("mods_catalog.json")
            entries = tuple(ModCatalogEntry.model_validate(item) for item in raw)
        self._state: tuple[tuple[ModCatalogEntry, ...], dict[str, ModCatalogEntry]] = (
            entries,
            {entry.id: entry for entry in entries},
        )

    def update_entries(self, entries: tuple[ModCatalogEntry, ...]) -> None:
        """Atomically swap active mod catalog entries and lookup table."""
        self._state = (entries, {entry.id: entry for entry in entries})

    def list_entries(
        self,
        *,
        game_id: str | None = None,
        tier: ModTier | None = None,
    ) -> list[ModCatalogEntry]:
        results = list(self._state[0])
        if game_id:
            results = [e for e in results if game_id in e.games]
        if tier:
            results = [e for e in results if e.tier == tier]
        return results

    def get(self, mod_id: str) -> ModCatalogEntry:
        safe_id = sanitize_mod_id(mod_id)
        by_id = self._state[1]
        if safe_id not in by_id:
            raise KeyError(f"Unknown mod_id: {safe_id}")
        return by_id[safe_id]
