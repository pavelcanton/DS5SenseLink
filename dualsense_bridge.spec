"""PyInstaller specification for standalone Windows DS5SenseLink.exe."""

from __future__ import annotations

import importlib.metadata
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


_FALLBACK_LOCKED_PACKAGES: tuple[str, ...] = (
    "aiohappyeyeballs",
    "aiohttp",
    "aiosignal",
    "annotated-types",
    "attrs",
    "frozenlist",
    "idna",
    "multidict",
    "propcache",
    "pydantic",
    "pydantic-core",
    "typing-extensions",
    "typing-inspection",
    "yarl",
)
_LICENSE_FILE_TOKENS: tuple[str, ...] = ("license", "licence", "notice", "copying", "authors")
_SBOM_FILE_SUFFIXES: tuple[str, ...] = (".cyclonedx.json",)


def _normalize_dist_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip()).lower()


def _parse_locked_packages() -> tuple[str, ...]:
    lock_path = ROOT / "requirements.lock"
    if _is_symlink_or_junction(lock_path):
        raise ValueError(f"Refusing symlink or junction lockfile: {lock_path.name}")
    if not lock_path.is_file():
        return _FALLBACK_LOCKED_PACKAGES
    pkgs: list[str] = []
    for line in lock_path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "==" not in stripped:
            continue
        pkg = _normalize_dist_name(stripped.split("==", 1)[0])
        if pkg and pkg not in pkgs:
            pkgs.append(pkg)
    return tuple(pkgs) if pkgs else _FALLBACK_LOCKED_PACKAGES


def _collect_dist_license_entries(
    pkg_name: str,
) -> tuple[list[tuple[pathlib.Path, str, str]], list[tuple[pathlib.Path, str]]]:
    try:
        dist = importlib.metadata.distribution(pkg_name)
    except importlib.metadata.PackageNotFoundError:
        return [], []
    version = str(dist.version or "")
    norm = _normalize_dist_name(pkg_name)
    found: list[tuple[pathlib.Path, str, str]] = []
    sboms: list[tuple[pathlib.Path, str]] = []
    seen_paths: set[pathlib.Path] = set()
    for rel in sorted(dist.files or (), key=str):
        rel_posix = str(rel).replace("\\", "/")
        base_lower = pathlib.Path(rel_posix).name.lower()
        is_lic = any(tok in base_lower for tok in _LICENSE_FILE_TOKENS)
        is_sbom = base_lower.endswith(_SBOM_FILE_SUFFIXES)
        if not is_lic and not is_sbom:
            continue
        located = pathlib.Path(str(dist.locate_file(rel)))
        if _is_symlink_or_junction(located) or _is_symlink_or_junction(located.parent):
            raise ValueError(f"Refusing symlink or junction license file: {rel_posix}")
        if not located.is_file():
            continue
        resolved = located.resolve()
        if resolved in seen_paths:
            continue
        seen_paths.add(resolved)
        parts = pathlib.PurePosixPath(rel_posix).parts
        sub_parts: list[str] = []
        if "licenses" in parts:
            idx = parts.index("licenses")
            sub_parts = [p for p in parts[idx + 1 : -1] if p not in ("", ".", "..")]
        dest_dir = (
            f"licenses/third_party/{norm}/{'/'.join(sub_parts)}"
            if sub_parts
            else f"licenses/third_party/{norm}"
        )
        if is_sbom:
            sboms.append((resolved, f"licenses/third_party/{norm}"))
        else:
            found.append((resolved, dest_dir, version))
    return found, sboms


def _find_cpython_license() -> pathlib.Path | None:
    for base in (pathlib.Path(sys.base_prefix), pathlib.Path(sys.prefix)):
        cand = base / "LICENSE.txt"
        if _is_symlink_or_junction(cand):
            raise ValueError(f"Refusing symlink or junction CPython license: {cand.name}")
        if cand.is_file():
            return cand.resolve()
    return None


def _build_consolidated_license_files(
    gen_dir: pathlib.Path,
    project_license: pathlib.Path,
    collected: list[tuple[str, str, pathlib.Path, str]],
    cpython_license: pathlib.Path | None,
) -> tuple[pathlib.Path, pathlib.Path]:
    from dualsense_bridge.legal import build_consolidated_license_texts

    if _is_symlink_or_junction(gen_dir) or _is_symlink_or_junction(gen_dir.parent):
        raise ValueError(f"Refusing symlink or junction license build dir: {gen_dir.name}")
    gen_dir.mkdir(parents=True, exist_ok=True)

    notice_text, tpl_text = build_consolidated_license_texts(
        project_license_text=project_license.read_text(encoding="utf-8", errors="replace").strip(),
        collected=collected,
        cpython_license=cpython_license,
    )
    notice_path = gen_dir / "NOTICE"
    tpl_path = gen_dir / "THIRD_PARTY_LICENSES.txt"
    for out_path in (notice_path, tpl_path):
        if _is_symlink_or_junction(out_path):
            raise ValueError(f"Refusing symlink/junction generated file: {out_path.name}")
    notice_path.write_text(notice_text, encoding="utf-8", newline="\n")
    tpl_path.write_text(tpl_text, encoding="utf-8", newline="\n")
    return notice_path, tpl_path


def _collect_license_datas() -> list[tuple[str, str]]:
    """Collect project LICENSE, locked dist-info licenses/NOTICEs, CPython, and summaries."""
    project_license = ROOT / "LICENSE"
    if _is_symlink_or_junction(project_license) or not project_license.is_file():
        raise RuntimeError("Project LICENSE file is missing or unsafe")

    items: list[tuple[str, str]] = [(str(project_license), ".")]
    for opt_name in ("NOTICE", "THIRD_PARTY_LICENSES.txt"):
        opt_path = ROOT / opt_name
        if _is_symlink_or_junction(opt_path):
            raise ValueError(f"Refusing symlink or junction root notice file: {opt_name}")
        if opt_path.is_file():
            items.append((str(opt_path), "."))

    collected: list[tuple[str, str, pathlib.Path, str]] = []
    for pkg in (*_parse_locked_packages(), "pyinstaller"):
        lic_entries, sbom_entries = _collect_dist_license_entries(pkg)
        for src_path, dest_dir, version in lic_entries:
            items.append((str(src_path), dest_dir))
            collected.append((pkg, version, src_path, dest_dir))
        for sbom_path, sbom_dest in sbom_entries:
            items.append((str(sbom_path), sbom_dest))

    cpython_lic = _find_cpython_license()
    if cpython_lic is not None:
        items.append((str(cpython_lic), "licenses/cpython"))

    default_work = ROOT / "build" / "dualsense_bridge"
    work_base = pathlib.Path(str(globals().get("workpath") or default_work))
    notice_gen, tpl_gen = _build_consolidated_license_files(
        work_base / "licenses", project_license, collected, cpython_lic
    )
    existing_root_dests = {pathlib.Path(src).name for src, dst in items if dst == "."}
    if "NOTICE" not in existing_root_dests:
        items.append((str(notice_gen), "."))
    if "THIRD_PARTY_LICENSES.txt" not in existing_root_dests:
        items.append((str(tpl_gen), "."))
    return items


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
    license_items = _collect_license_datas()
    return [*static_items, *data_items, *license_items]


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
                            StringStruct("CompanyName", "DS5SenseLink Contributors"),
                            StringStruct(
                                "FileDescription",
                                "DS5SenseLink — DualSense PC Adapter, Trigger Lab & Haptics Studio",
                            ),
                            StringStruct("FileVersion", version_str),
                            StringStruct("InternalName", "DS5SenseLink"),
                            StringStruct(
                                "LegalCopyright",
                                "MIT License; includes third-party OSS & MS VC++ Runtime "
                                "(see LICENSE, NOTICE, THIRD_PARTY_LICENSES)",
                            ),
                            StringStruct("OriginalFilename", "DS5SenseLink.exe"),
                            StringStruct("ProductName", "DS5SenseLink"),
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


def _keep_bundle_binary(entry: tuple[str, str, str]) -> bool:
    """Exclude Windows 10/11 OS-provided UCRT and ApiSet stub DLLs from standalone bundle."""
    name = pathlib.PurePosixPath(entry[0].replace("\\", "/")).name.lower()
    return name != "ucrtbase.dll" and not name.startswith("api-ms-win-")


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
    "pyexpat",
    "pytest",
    "ruff",
    "setuptools",
    "test",
    "tkinter",
    "tzdata",
    "unittest",
    "xml",
    "xmlrpc",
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
a.binaries[:] = [entry for entry in a.binaries if _keep_bundle_binary(entry)]

pyz = PYZ(a.pure)  # noqa: F821

if BUILD_MODE == "onedir":
    exe = EXE(  # noqa: F821
        pyz,
        a.scripts,
        [],
        exclude_binaries=True,
        name="DS5SenseLink",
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
        name="DS5SenseLink",
    )
else:
    exe = EXE(  # noqa: F821
        pyz,
        a.scripts,
        a.binaries,
        a.datas,
        [],
        name="DS5SenseLink",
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
