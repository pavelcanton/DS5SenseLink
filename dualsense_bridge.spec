# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller specification for standalone Windows DualSenseBridge.exe."""

from __future__ import annotations

import os
import pathlib
import re
import sys

from PyInstaller.utils.hooks import collect_submodules

try:
    from PyInstaller.utils.win32.versioninfo import (
        FixedFileInfo,
        StringFileInfo,
        StringStruct,
        StringTable,
        VarFileInfo,
        VarStruct,
        VSVersionInfo,
    )
except ImportError:
    VSVersionInfo = None

ROOT = pathlib.Path(SPECPATH).resolve()  # noqa: F821
SRC_DIR = ROOT / "src"
PKG_DIR = SRC_DIR / "dualsense_bridge"
BUILD_MODE = os.environ.get("DUALSENSE_BUILD_MODE", "onefile").strip().lower()


def _read_version() -> str:
    init_text = (PKG_DIR / "__init__.py").read_text(encoding="utf-8")
    match = re.search(r'^__version__\s*=\s*"([^"]+)"', init_text, re.MULTILINE)
    return match.group(1) if match else "0.2.0"


def _parse_version_tuple(version_str: str) -> tuple[int, int, int, int]:
    parts = [int(p) for p in re.findall(r"\d+", version_str)[:4]]
    while len(parts) < 4:
        parts.append(0)
    return (parts[0], parts[1], parts[2], parts[3])


def _collect_bundle_datas() -> list[tuple[str, str]]:
    items: list[tuple[str, str]] = []
    static_root = PKG_DIR / "web" / "static"
    for asset in sorted(static_root.iterdir()):
        if asset.is_file():
            items.append((str(asset), "dualsense_bridge/web/static"))
    data_root = PKG_DIR / "data"
    for catalog in sorted(data_root.glob("*.json")):
        if catalog.is_file():
            items.append((str(catalog), "dualsense_bridge/data"))
    return items


def _build_version_info(version_str: str) -> object | None:
    if sys.platform != "win32" or VSVersionInfo is None:
        return None
    ver_tuple = _parse_version_tuple(version_str)
    return VSVersionInfo(
        ffi=FixedFileInfo(
            filevers=ver_tuple,
            prodvers=ver_tuple,
            mask=0x3F,
            flags=0x0,
            OS=0x40004,
            fileType=0x1,
            subtype=0x0,
            date=(0, 0),
        ),
        kids=[
            StringFileInfo(
                [
                    StringTable(
                        "040904B0",
                        [
                            StringStruct("CompanyName", "DualSense Bridge Contributors"),
                            StringStruct(
                                "FileDescription",
                                "DualSense Bridge — PC Software Adapter & Workbench",
                            ),
                            StringStruct("FileVersion", version_str),
                            StringStruct("InternalName", "DualSenseBridge"),
                            StringStruct("LegalCopyright", "MIT License"),
                            StringStruct("OriginalFilename", "DualSenseBridge.exe"),
                            StringStruct("ProductName", "DualSense Bridge"),
                            StringStruct("ProductVersion", version_str),
                        ],
                    )
                ]
            ),
            VarFileInfo([VarStruct("Translation", [1033, 1200])]),
        ],
    )


APP_VERSION = _read_version()
ICON_PATH = ROOT / "build" / "dualsense_bridge.ico"
VERSION_INFO = _build_version_info(APP_VERSION)

if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

HIDDEN_IMPORTS = sorted(
    {
        *collect_submodules("dualsense_bridge"),
        *collect_submodules("aiohttp"),
        *collect_submodules("pydantic"),
        "dualsense_bridge.audio.resampler",
        "aiohappyeyeballs",
        "aiosignal",
        "annotated_types",
        "attrs",
        "charset_normalizer",
        "frozenlist",
        "idna",
        "multidict",
        "propcache",
        "pydantic_core",
        "pydantic_core._pydantic_core",
        "typing_extensions",
        "winreg",
        "yarl",
    }
)

a = Analysis(  # noqa: F821
    [str(PKG_DIR / "__main__.py")],
    pathex=[str(SRC_DIR)],
    binaries=[],
    datas=_collect_bundle_datas(),
    hiddenimports=HIDDEN_IMPORTS,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["PIL", "mypy", "pytest", "ruff", "test", "tkinter", "unittest"],
    noarchive=False,
    optimize=0,
)

pyz = PYZ(a.pure)  # noqa: F821

if BUILD_MODE == "onedir":
    exe = EXE(  # noqa: F821
        pyz,
        a.scripts,
        [],
        exclude_binaries=True,
        name="DualSenseBridge",
        debug=False,
        bootloader_ignore_signals=False,
        strip=False,
        upx=False,
        console=True,
        disable_windowed_traceback=False,
        argv_emulation=False,
        target_arch=None,
        codesign_identity=None,
        entitlements_file=None,
        icon=str(ICON_PATH) if ICON_PATH.is_file() else None,
        version=VERSION_INFO,
    )
    coll = COLLECT(  # noqa: F821
        exe,
        a.binaries,
        a.datas,
        strip=False,
        upx=False,
        upx_exclude=[],
        name="DualSenseBridge",
    )
else:
    exe = EXE(  # noqa: F821
        pyz,
        a.scripts,
        a.binaries,
        a.datas,
        [],
        name="DualSenseBridge",
        debug=False,
        bootloader_ignore_signals=False,
        strip=False,
        upx=False,
        upx_exclude=[],
        runtime_tmpdir=None,
        console=True,
        disable_windowed_traceback=False,
        argv_emulation=False,
        target_arch=None,
        codesign_identity=None,
        entitlements_file=None,
        icon=str(ICON_PATH) if ICON_PATH.is_file() else None,
        version=VERSION_INFO,
    )
