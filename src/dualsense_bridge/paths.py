"""Frozen-aware runtime resource and writable user-data paths (Layer 0, pure stdlib)."""

from __future__ import annotations

import os
import pathlib
import sys

APP_DATA_DIR_NAME: str = "DualSenseBridge"
ENV_DATA_DIR: str = "DUALSENSE_DATA_DIR"


def is_frozen() -> bool:
    """Return True when running inside a PyInstaller frozen executable."""
    return bool(getattr(sys, "frozen", False))


def _meipass_path() -> pathlib.Path | None:
    meipass = getattr(sys, "_MEIPASS", None)
    if is_frozen() and meipass:
        return pathlib.Path(str(meipass)).resolve()
    return None


def bundle_root() -> pathlib.Path:
    """Return PyInstaller _MEIPASS extraction root when frozen, else the package root."""
    meipass = _meipass_path()
    if meipass is not None:
        return meipass
    return pathlib.Path(__file__).resolve().parent


def _package_resource_root() -> pathlib.Path:
    meipass = _meipass_path()
    if meipass is not None:
        return meipass / "dualsense_bridge"
    return pathlib.Path(__file__).resolve().parent


def static_dir() -> pathlib.Path:
    """Return directory containing Web UI static assets in both dev and frozen modes."""
    return _package_resource_root() / "web" / "static"


def data_file(filename: str) -> pathlib.Path:
    """Resolve a bundled read-only data file inside dualsense_bridge/data."""
    if (
        not filename
        or "/" in filename
        or "\\" in filename
        or "\x00" in filename
        or filename in (".", "..")
    ):
        raise ValueError(f"Invalid bundled data filename: {filename!r}")
    data_dir = (_package_resource_root() / "data").resolve()
    resolved = (data_dir / filename).resolve()
    if resolved.parent != data_dir:
        raise ValueError(f"Invalid bundled data filename: {filename!r}")
    return resolved


def _env_data_dir() -> str:
    return os.environ.get(ENV_DATA_DIR, "").strip()


def user_data_dir(*, create: bool = True) -> pathlib.Path:
    """Return writable per-user data root (%LOCALAPPDATA%\\DualSenseBridge when frozen)."""
    override = _env_data_dir()
    if override:
        target = pathlib.Path(override).expanduser().resolve()
        if create:
            target.mkdir(parents=True, exist_ok=True)
        return target
    if is_frozen():
        local_appdata = os.environ.get("LOCALAPPDATA", "").strip()
        base = (
            pathlib.Path(local_appdata) / APP_DATA_DIR_NAME
            if local_appdata
            else pathlib.Path.home() / ".dualsense_bridge"
        )
        target = base.resolve()
        if create:
            target.mkdir(parents=True, exist_ok=True)
        return target
    return pathlib.Path.cwd()


def default_profiles_dir() -> pathlib.Path:
    """Return default profiles dir (per-user data dir when frozen/overridden, relative in dev)."""
    if is_frozen() or _env_data_dir():
        return user_data_dir() / "profiles"
    return pathlib.Path("profiles")


def default_mods_staging_dir() -> pathlib.Path:
    """Return default Mod Hub staging dir (per-user data dir when frozen/overridden, else dev)."""
    if is_frozen() or _env_data_dir():
        return user_data_dir() / "downloads" / "mods"
    return pathlib.Path("downloads/mods")


def default_mods_backup_dir() -> pathlib.Path:
    """Return default Mod Hub backup dir (per-user data dir when frozen/overridden, else dev)."""
    if is_frozen() or _env_data_dir():
        return user_data_dir() / "downloads" / "backups"
    return pathlib.Path("downloads/backups")


def default_catalogs_dir() -> pathlib.Path:
    """Return writable dir for synced catalog overlays and user-added games/mods."""
    if is_frozen() or _env_data_dir():
        return user_data_dir() / "catalogs"
    return pathlib.Path("catalogs")


__all__ = [
    "APP_DATA_DIR_NAME",
    "ENV_DATA_DIR",
    "bundle_root",
    "data_file",
    "default_catalogs_dir",
    "default_mods_backup_dir",
    "default_mods_staging_dir",
    "default_profiles_dir",
    "is_frozen",
    "static_dir",
    "user_data_dir",
]
