"""Curated DualSense Mod Hub catalog & strict HTTPS URL allowlist (Layer 3)."""

from __future__ import annotations

import logging
import re
import threading
from collections.abc import Iterable, Mapping
from types import MappingProxyType
from typing import Any, Literal
from urllib.parse import urlparse, urlsplit

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from dualsense_bridge.data import load_json_resource

_LOGGER = logging.getLogger(__name__)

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
ALLOWED_GITHUB_PAGE_HOSTS: frozenset[str] = frozenset({"github.com"})
ALLOWED_NEXUS_PAGE_HOSTS: frozenset[str] = frozenset({"nexusmods.com", "www.nexusmods.com"})

_MAX_URL_LENGTH = 2048
_MAX_STARS = 10_000_000
_SAFE_MOD_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")
_SAFE_GAME_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")
_SAFE_ASSET_TYPE_RE = re.compile(r"^[a-zA-Z0-9]{1,16}$")
_SHA256_HEX_EXACT_RE = re.compile(r"^[a-fA-F0-9]{64}$")
_NEXUS_FILES_API_PATH_RE = re.compile(
    r"^/v1/games/[a-zA-Z0-9_-]{1,64}/mods/[0-9]{1,12}/files\.json$"
)
_GITHUB_RELEASE_API_PATH_RE = re.compile(
    r"^/repos/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+/releases/(?:latest|tags/[A-Za-z0-9._/%+-]+)$"
)
_RFC1123_HOST_RE = re.compile(
    r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
_VALID_TLD_RE = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$")
_WIN_RESERVED_NAMES: frozenset[str] = frozenset(
    {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$"}
    | {f"COM{i}" for i in range(10)}
    | {f"LPT{i}" for i in range(10)}
    | {f"COM{sup}" for sup in ("\u00b9", "\u00b2", "\u00b3")}
    | {f"LPT{sup}" for sup in ("\u00b9", "\u00b2", "\u00b3")}
)


def _has_control_chars(value: str) -> bool:
    return any(
        ord(ch) < 0x20
        or ord(ch) == 0x7F
        or 0x80 <= ord(ch) <= 0x9F
        or 0xD800 <= ord(ch) <= 0xDFFF
        or ch in ("\u2028", "\u2029")
        for ch in value
    )


def _validate_bounded_text(value: Any, *, field_name: str, min_len: int, max_len: int) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string")
    if _has_control_chars(value):
        raise ValueError(f"{field_name} must not contain control characters")
    cleaned = value.strip()
    if len(cleaned) < min_len or len(cleaned) > max_len:
        raise ValueError(
            f"{field_name} length must be in [{min_len}, {max_len}], got {len(cleaned)}"
        )
    return cleaned


def is_windows_reserved_name(component: object) -> bool:
    """Return True if a path component collides with any Windows reserved DOS/device name."""
    if not isinstance(component, str):
        return False
    base = component.split(":", 1)[0]
    stem = base.rstrip(" .").split(".", 1)[0].rstrip(" .").upper()
    return stem in _WIN_RESERVED_NAMES


def sanitize_mod_id(mod_id: str) -> str:
    """Validate mod identifier to prevent path traversal or Windows device-name collisions."""
    if not isinstance(mod_id, str):
        raise ValueError(f"Invalid mod_id {mod_id!r}: must be a string")
    if _has_control_chars(mod_id):
        raise ValueError(f"Invalid mod_id {mod_id!r}: control or surrogate characters blocked")
    cleaned = mod_id.strip()
    if not _SAFE_MOD_ID_RE.match(cleaned) or is_windows_reserved_name(cleaned):
        raise ValueError(
            f"Invalid mod_id {mod_id!r}: must match ^[a-zA-Z0-9_-]{{1,64}}$ "
            "and not be a reserved OS name"
        )
    return cleaned


def _parse_strict_https_host(url: str) -> str:
    """Validate strict HTTPS URL syntax, authority, port and RFC 1123 hostname."""
    if not isinstance(url, str) or not url or len(url) > _MAX_URL_LENGTH:
        raise ValueError("Blocked malformed or oversized download URL")
    if url != url.strip() or "\\" in url:
        raise ValueError("Blocked malformed download URL")
    if not url.startswith("https://"):
        raise ValueError("Blocked non-HTTPS download URL")
    if any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in url):
        raise ValueError("Blocked whitespace, control, or non-ASCII characters in URL")
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise ValueError("Blocked non-HTTPS download URL")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Blocked URL containing embedded credentials")
    netloc = parsed.netloc
    if not netloc:
        raise ValueError("Blocked unsafe URL authority")
    if ":" in netloc:
        host_part, _, port_part = netloc.partition(":")
        if port_part != "443":
            raise ValueError("Blocked non-standard or invalid HTTPS port in URL")
    else:
        host_part = netloc
    host = host_part.lower()
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    if not host or not _RFC1123_HOST_RE.match(host) or not _VALID_TLD_RE.match(tld):
        raise ValueError(f"Blocked invalid RFC 1123 hostname {host[:128]!r}")
    return host


def validate_download_url(
    url: str,
    *,
    allow_github: bool = True,
    allow_nexus_api: bool = False,
    allow_nexus_cdn: bool = False,
) -> str:
    """Enforce strict HTTPS-only host & port allowlist before any request or redirect hop."""
    host = _parse_strict_https_host(url)
    if allow_github and host in ALLOWED_GITHUB_HOSTS:
        return url
    if allow_nexus_api and host in ALLOWED_NEXUS_API_HOSTS:
        return url
    if allow_nexus_cdn and (host == "nexus-cdn.com" or host.endswith(".nexus-cdn.com")):
        return url
    raise ValueError(f"Blocked non-allowlisted download host {host!r}")


def _validate_release_api_for_tier(tier: ModTier, url: str) -> None:
    parsed = urlsplit(url)
    path_lower = parsed.path.lower()
    if (
        "?" in url
        or "#" in url
        or ";" in parsed.path
        or ".." in parsed.path
        or "//" in parsed.path
        or any(seg in (".", "..") for seg in parsed.path.split("/"))
        or "%2e" in path_lower
        or "%25" in path_lower
        or "%2f" in path_lower
        or "%5c" in path_lower
        or "%00" in path_lower
    ):
        raise ValueError("Blocked unsafe query/fragment/traversal in release_api_url")
    if tier == "nexusmods":
        validate_download_url(url, allow_github=False, allow_nexus_api=True)
        if not _NEXUS_FILES_API_PATH_RE.match(parsed.path):
            raise ValueError(
                "NexusMods release_api_url must match /v1/games/<game>/mods/<id>/files.json"
            )
        return
    host = _parse_strict_https_host(url)
    if host != "api.github.com":
        raise ValueError(f"GitHub release_api_url must target api.github.com, got {host!r}")
    if not _GITHUB_RELEASE_API_PATH_RE.match(parsed.path):
        raise ValueError(
            "GitHub release_api_url must match /repos/<owner>/<repo>/releases/(latest|tags/...)"
        )


def _validate_page_url_for_tier(tier: ModTier, url: str) -> None:
    host = _parse_strict_https_host(url)
    allowed = ALLOWED_NEXUS_PAGE_HOSTS if tier == "nexusmods" else ALLOWED_GITHUB_PAGE_HOSTS
    if host not in allowed:
        raise ValueError(f"Blocked non-allowlisted page_url host {host!r} for tier {tier!r}")


class ModCatalogEntry(BaseModel):
    """Immutable curated mod catalog entry."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str
    name: str
    tier: ModTier
    category: str
    games: tuple[str, ...] = Field(default=(), max_length=128)
    repo: str
    version: str
    license: str
    stars: int = Field(ge=0, le=_MAX_STARS)
    trust: ModTrust
    bridge_mode: ModBridgeMode
    asset_type: str
    release_api_url: str
    page_url: str
    sha256_asset_pattern: str | None = None
    pinned_sha256: str | None = None
    requires_manual_exec: bool = False
    requires: tuple[str, ...] = Field(default=(), max_length=32)
    notes: str = ""

    @field_validator("id")
    @classmethod
    def _validate_id(cls, value: str) -> str:
        return sanitize_mod_id(value)

    @field_validator("name", mode="before")
    @classmethod
    def _validate_name(cls, value: Any) -> str:
        return _validate_bounded_text(value, field_name="name", min_len=1, max_len=160)

    @field_validator("category", mode="before")
    @classmethod
    def _validate_category(cls, value: Any) -> str:
        return _validate_bounded_text(value, field_name="category", min_len=1, max_len=64)

    @field_validator("repo", mode="before")
    @classmethod
    def _validate_repo(cls, value: Any) -> str:
        return _validate_bounded_text(value, field_name="repo", min_len=1, max_len=160)

    @field_validator("version", mode="before")
    @classmethod
    def _validate_version(cls, value: Any) -> str:
        return _validate_bounded_text(value, field_name="version", min_len=1, max_len=64)

    @field_validator("license", mode="before")
    @classmethod
    def _validate_license(cls, value: Any) -> str:
        return _validate_bounded_text(value, field_name="license", min_len=1, max_len=64)

    @field_validator("asset_type", mode="before")
    @classmethod
    def _validate_asset_type(cls, value: Any) -> str:
        cleaned = _validate_bounded_text(value, field_name="asset_type", min_len=1, max_len=16)
        if not _SAFE_ASSET_TYPE_RE.match(cleaned):
            raise ValueError(f"Invalid asset_type {value!r}: must match ^[a-zA-Z0-9]{{1,16}}$")
        return cleaned

    @field_validator("games", mode="before")
    @classmethod
    def _validate_games(cls, value: Any) -> tuple[str, ...]:
        if isinstance(value, (str, bytes, bytearray)) or not isinstance(value, (list, tuple)):
            raise ValueError("games must be a list or tuple of game identifiers")
        if len(value) > 128:
            raise ValueError(f"games exceeds max length of 128, got {len(value)}")
        validated: list[str] = []
        for item in value:
            if not isinstance(item, str) or not _SAFE_GAME_ID_RE.match(item):
                raise ValueError(
                    f"Invalid game id {item!r}: must match ^[a-zA-Z0-9_-]{{1,64}}$"
                )
            validated.append(item)
        return tuple(validated)

    @field_validator("stars", mode="before")
    @classmethod
    def _validate_stars(cls, value: Any) -> int:
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError("stars must be an integer (not bool)")
        return value

    @field_validator("requires_manual_exec", mode="before")
    @classmethod
    def _validate_requires_manual_exec(cls, value: Any) -> bool:
        if not isinstance(value, bool):
            raise ValueError("requires_manual_exec must be a bool")
        return value

    @field_validator("requires", mode="before")
    @classmethod
    def _validate_requires(cls, value: Any) -> tuple[str, ...]:
        if value is None:
            return ()
        if isinstance(value, (str, bytes, bytearray)) or not isinstance(value, (list, tuple)):
            raise ValueError("requires must be a list or tuple of mod identifiers")
        if len(value) > 32:
            raise ValueError(f"requires exceeds max length of 32, got {len(value)}")
        validated: list[str] = []
        seen: set[str] = set()
        for item in value:
            safe = sanitize_mod_id(item)
            if safe not in seen:
                seen.add(safe)
                validated.append(safe)
        return tuple(validated)

    @field_validator("sha256_asset_pattern", mode="before")
    @classmethod
    def _validate_sha256_asset_pattern(cls, value: Any) -> str | None:
        if value is None:
            return None
        cleaned = _validate_bounded_text(
            value, field_name="sha256_asset_pattern", min_len=1, max_len=128
        )
        if "/" in cleaned or "\\" in cleaned or ".." in cleaned:
            raise ValueError(f"Unsafe path characters in sha256_asset_pattern: {value!r}")
        return cleaned

    @field_validator("notes", mode="before")
    @classmethod
    def _validate_notes(cls, value: Any) -> str:
        if not isinstance(value, str):
            raise ValueError("notes must be a string")
        if _has_control_chars(value):
            raise ValueError("notes must not contain control characters")
        if len(value) > 1000:
            raise ValueError(f"notes exceeds maximum length of 1000, got {len(value)}")
        return value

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
        if _has_control_chars(value):
            raise ValueError("pinned_sha256 must not contain control or surrogate characters")
        cleaned = value.strip().lower()
        if not _SHA256_HEX_EXACT_RE.match(cleaned):
            raise ValueError("pinned_sha256 must be a 64-character hexadecimal SHA-256 digest")
        return cleaned

    @model_validator(mode="after")
    def _validate_release_api_url(self) -> ModCatalogEntry:
        _validate_release_api_for_tier(self.tier, self.release_api_url)
        _validate_page_url_for_tier(self.tier, self.page_url)
        return self


_CatalogState = tuple[tuple[ModCatalogEntry, ...], Mapping[str, ModCatalogEntry]]


def _build_state(entries: Iterable[ModCatalogEntry]) -> _CatalogState:
    if isinstance(entries, (str, bytes, bytearray)):
        raise ValueError("Catalog entries must be an iterable of ModCatalogEntry")
    materialized = tuple(entries)
    by_id: dict[str, ModCatalogEntry] = {}
    seen_folded: set[str] = set()
    for entry in materialized:
        if not isinstance(entry, ModCatalogEntry):
            raise ValueError(f"Expected ModCatalogEntry, got {type(entry).__name__}")
        folded = entry.id.casefold()
        if folded in seen_folded:
            raise ValueError(f"Duplicate mod_id in catalog (case-colliding): {entry.id!r}")
        seen_folded.add(folded)
        by_id[entry.id] = entry
    return (materialized, MappingProxyType(by_id))


class ModCatalog:
    """Repository of curated Tier 1 GitHub Releases, synced overlays, and user mod entries."""

    def __init__(self, entries: Iterable[ModCatalogEntry] | None = None) -> None:
        self._lock = threading.RLock()
        if entries is None:
            raw: object = load_json_resource("mods_catalog.json")
            if not isinstance(raw, list):
                raise ValueError("Bundled mods_catalog.json must be a JSON array")
            parsed = tuple(ModCatalogEntry.model_validate(item) for item in raw)
            self._state: _CatalogState = _build_state(parsed)
        else:
            self._state = _build_state(entries)

    def update_entries(self, entries: Iterable[ModCatalogEntry]) -> None:
        """Atomically validate and swap active mod catalog entries and lookup table."""
        new_state = _build_state(entries)
        with self._lock:
            self._state = new_state

    def reload_from_raw(self, raw: object) -> bool:
        """Validate a raw catalog payload and atomically swap, retaining previous state on error."""
        try:
            if not isinstance(raw, list):
                raise ValueError("Raw mod catalog payload must be a list")
            parsed = tuple(ModCatalogEntry.model_validate(item) for item in raw)
            new_state = _build_state(parsed)
        except (ValidationError, ValueError, TypeError) as exc:
            _LOGGER.warning("Ignoring corrupt mod catalog reload payload: %s", type(exc).__name__)
            return False
        with self._lock:
            self._state = new_state
        return True

    def list_entries(
        self,
        *,
        game_id: str | None = None,
        tier: ModTier | None = None,
    ) -> list[ModCatalogEntry]:
        with self._lock:
            entries = self._state[0]
        results = list(entries)
        if game_id:
            results = [e for e in results if game_id in e.games]
        if tier:
            results = [e for e in results if e.tier == tier]
        return results

    def get(self, mod_id: str) -> ModCatalogEntry:
        safe_id = sanitize_mod_id(mod_id)
        with self._lock:
            by_id = self._state[1]
        if safe_id not in by_id:
            raise KeyError(f"Unknown mod_id: {safe_id}")
        return by_id[safe_id]
