"""PyInstaller specification for standalone Windows DualSenseBridge.exe."""

from __future__ import annotations

import os
import pathlib
import re
import stat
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
if BUILD_MODE not in ("onefile", "onedir"):
    raise ValueError(f"Unsupported DUALSENSE_BUILD_MODE: {BUILD_MODE!r} (expected onefile|onedir)")


_FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
_IO_REPARSE_TAG_NAME_SURROGATE = 0x20000000


def _is_symlink_or_junction(path: pathlib.Path) -> bool:
    try:
        if path.is_symlink():
            return True
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        return True
    isjunction = getattr(os.path, "isjunction", None)
    if callable(isjunction):
        try:
            if bool(isjunction(path)):
                return True
        except (FileNotFoundError, NotADirectoryError):
            return False
        except OSError:
            return True
    try:
        st = os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        return True
    if stat.S_ISLNK(int(getattr(st, "st_mode", 0) or 0)):
        return True
    reparse_tag = int(getattr(st, "st_reparse_tag", 0) or 0)
    if reparse_tag != 0:
        return bool(reparse_tag & _IO_REPARSE_TAG_NAME_SURROGATE)
    return bool(int(getattr(st, "st_file_attributes", 0) or 0) & _FILE_ATTRIBUTE_REPARSE_POINT)


def _read_version() -> str:
    init_path = PKG_DIR / "__init__.py"
    init_text = init_path.read_text(encoding="utf-8")
    match = re.search(r'^__version__\s*=\s*"([^"]+)"', init_text, re.MULTILINE)
    if not match:
        raise RuntimeError(f"Could not parse __version__ from {init_path.name}")
    return match.group(1)


def _parse_version_tuple(version_str: str) -> tuple[int, int, int, int]:
    parts = [max(0, min(65535, int(p))) for p in re.findall(r"\d+", version_str)[:4]]
    while len(parts) < 4:
        parts.append(0)
    return (parts[0], parts[1], parts[2], parts[3])


def _collect_bundle_datas() -> list[tuple[str, str]]:
    static_items: list[tuple[str, str]] = []
    static_root = PKG_DIR / "web" / "static"
    if _is_symlink_or_junction(static_root):
        raise ValueError(f"Refusing symlink or junction static root: {static_root.name}")
    for asset in sorted(static_root.iterdir()):
        if _is_symlink_or_junction(asset):
            raise ValueError(f"Refusing symlink or junction static asset: {asset.name}")
        if asset.is_file():
            static_items.append((str(asset), "dualsense_bridge/web/static"))
        elif asset.is_dir():
            for child in sorted(asset.iterdir()):
                if _is_symlink_or_junction(child):
                    raise ValueError(
                        f"Refusing symlink or junction static asset: {asset.name}/{child.name}"
                    )
                if child.is_file():
                    static_items.append(
                        (str(child), f"dualsense_bridge/web/static/{asset.name}")
                    )
    if not static_items:
        raise RuntimeError("No Web UI static assets found to bundle")

    data_items: list[tuple[str, str]] = []
    data_root = PKG_DIR / "data"
    if _is_symlink_or_junction(data_root):
        raise ValueError(f"Refusing symlink or junction data root: {data_root.name}")
    for catalog in sorted(data_root.glob("*.json")):
        if _is_symlink_or_junction(catalog):
            raise ValueError(f"Refusing symlink or junction catalog file: {catalog.name}")
        if catalog.is_file():
            data_items.append((str(catalog), "dualsense_bridge/data"))
    if not data_items:
        raise RuntimeError("No bundled JSON catalogs found to bundle")
    return [*static_items, *data_items]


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
if _is_symlink_or_junction(ICON_PATH) or _is_symlink_or_junction(ICON_PATH.parent):
    raise ValueError(f"Refusing symlink or junction icon path: {ICON_PATH.name}")
VERSION_INFO = _build_version_info(APP_VERSION)

if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))


def _allow_aiohttp_submodule(name: str) -> bool:
    parts = name.split(".")
    return "pytest_plugin" not in parts and "test_utils" not in parts


def _allow_pydantic_submodule(name: str) -> bool:
    parts = name.split(".")
    return "v1" not in parts and "mypy" not in parts


def _keep_bundle_data(entry: tuple[str, str, str]) -> bool:
    dest = entry[0].replace("\\", "/")
    return dest != "tzdata" and not dest.startswith("tzdata/") and "/tzdata/" not in dest


HIDDEN_IMPORTS = sorted(
    {
        *collect_submodules("dualsense_bridge"),
        *collect_submodules("aiohttp", filter=_allow_aiohttp_submodule),
        *collect_submodules("pydantic", filter=_allow_pydantic_submodule),
        "aiohappyeyeballs",
        "aiosignal",
        "annotated_types",
        "attrs",
        "frozenlist",
        "idna",
        "multidict",
        "propcache",
        "pydantic_core",
        "pydantic_core._pydantic_core",
        "typing_extensions",
        "typing_inspection",
        "winreg",
        "yarl",
    }
)

# Keep stdlib `zoneinfo` (required by pydantic); strip unused tzdata/tooling/legacy submodules.
EXCLUDES = [
    "PIL",
    "_pyrepl",
    "distutils",
    "doctest",
    "mypy",
    "pkg_resources",
    "pydantic.mypy",
    "pydantic.v1",
    "pydoc",
    "pytest",
    "ruff",
    "setuptools",
    "test",
    "tkinter",
    "tzdata",
    "unittest",
]

a = Analysis(  # noqa: F821
    [str(PKG_DIR / "__main__.py")],
    pathex=[str(SRC_DIR)],
    binaries=[],
    datas=_collect_bundle_datas(),
    hiddenimports=HIDDEN_IMPORTS,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=EXCLUDES,
    noarchive=False,
    optimize=1,
)
a.datas[:] = [entry for entry in a.datas if _keep_bundle_data(entry)]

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
        console=False,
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
        console=False,
        disable_windowed_traceback=False,
        argv_emulation=False,
        target_arch=None,
        codesign_identity=None,
        entitlements_file=None,
        icon=str(ICON_PATH) if ICON_PATH.is_file() else None,
        version=VERSION_INFO,
    )
