"""Reproducible Windows standalone .exe builder and automated live smoke test."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import hashlib
import http.client
import json
import os
import pathlib
import queue
import re
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from collections import deque
from collections.abc import Sequence
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

if TYPE_CHECKING:
    import aiohttp

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC_FILE = REPO_ROOT / "dualsense_bridge.spec"
ICON_FILE = REPO_ROOT / "build" / "dualsense_bridge.ico"
DIST_ONEFILE = REPO_ROOT / "dist" / "DS5SenseLink.exe"
DIST_ONEDIR = REPO_ROOT / "dist" / "DS5SenseLink" / "DS5SenseLink.exe"

_ICON_SIZES: tuple[tuple[int, int], ...] = (
    (16, 16), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256),
)
_URL_RE = re.compile(r"http://127\.0\.0\.1:(\d+)")
_CSRF_HEADER = "X-CSRF-Token"
_PYINSTALLER_TIMEOUT_S = 600
_RUDESKTOP_PORT = 3240
_FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
_IO_REPARSE_TAG_NAME_SURROGATE = 0x20000000
_LOCAL_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:[\\/]")
_UNC_OR_DEVICE_PREFIXES: tuple[str, ...] = ("\\\\", "//", "\\??\\", "/??/")
_QUOTED_PATH_PREFIX = (
    r"(?:\\\\[?.]\\|\\\\[^\\\r\n\"'\s]+\\|\\(?:Device|SystemRoot|\?\?)\\"
    r"|[A-Za-z]:(?:\\\\|[\\/])|file://|//[^/\r\n\"'\s]+/|/(?:Users|home)/"
    r"|/mnt/[a-z]/|~[\\/]|%[A-Za-z_][A-Za-z0-9_()]*%(?:\\\\|[\\/]))"
)
_QUOTED_PATH_DQ_RE = re.compile(
    r'"(?:' + _QUOTED_PATH_PREFIX + r'[^\r\n"]+|%[A-Za-z_][A-Za-z0-9_()]*%)"',
    re.IGNORECASE,
)
_QUOTED_PATH_SQ_RE = re.compile(
    r"'(?:" + _QUOTED_PATH_PREFIX + r"[^\r\n']+|%[A-Za-z_][A-Za-z0-9_()]*%)'",
    re.IGNORECASE,
)
_NEXT_PATH_OR_FLAG = (
    r"(?:[A-Za-z]:(?:\\\\|[\\/])|\\\\|\\(?:Device|SystemRoot|\?\?)\\|file://"
    r"|//[^/\r\n\s]+/|/(?:Users|home)/|/mnt/[a-z]/|~[\\/]|%[A-Za-z_]|--?[A-Za-z])"
)
_PROSE_STOPWORDS = r"(?:and|or|in|on|at|to|for|from|with|by|is|was|are|not|of|the|as|if|when)\b"
_ATOM_CHAR = r"(?:[^\s\\/\r\n\"',;:|<>?*()]|'(?=[A-Za-z0-9]))"
_BALANCED_PAREN = r"\([^\r\n\\/\"',;:|<>?*()]+\)"
_SEG_UNIT = rf"(?:{_ATOM_CHAR}|{_BALANCED_PAREN})+"
_PATH_SEP = r"(?:\\\\|[\\/])"
_DIR_SEGMENT = rf"(?:{_SEG_UNIT}(?:,?[ \t]+(?!{_NEXT_PATH_OR_FLAG}){_SEG_UNIT})*{_PATH_SEP})"
_NO_EXT_WORD = (
    rf"(?!{_NEXT_PATH_OR_FLAG})(?:[^\s\\/\r\n\"',;:|<>?*().]|'(?=[A-Za-z0-9])|{_BALANCED_PAREN})+"
)
_EXT_WORD = rf"(?:{_ATOM_CHAR}|{_BALANCED_PAREN})*\.[A-Za-z0-9]{{1,10}}(?=$|[\s\"',;:|<>?*().,;])"
_EXT_PATTERN = rf"(?:{_NO_EXT_WORD}[ \t]+){{0,5}}{_EXT_WORD}"
_TAIL_WORD = rf"(?!{_PROSE_STOPWORDS})(?!{_NEXT_PATH_OR_FLAG}){_SEG_UNIT}"
_FINAL_SEGMENT = rf"(?:{_EXT_PATTERN}|{_SEG_UNIT}(?:[ \t]+{_TAIL_WORD}){{0,4}})?"
_PATH_SCRUB_RE = re.compile(
    r"(?:\\\\\\\\[^\\\r\n\s\"',;:|<>?*]+\\\\"
    r"|\\\\[?.]\\(?:UNC\\[^\\\r\n\s\"',;:|<>?*]+\\|[A-Za-z]:[\\/])?"
    r"|\\\\[^\\\r\n\s\"',;:|<>?*]+\\"
    r"|\\\?\?\\(?:UNC\\[^\\\r\n\s\"',;:|<>?*]+\\|[A-Za-z]:[\\/])?"
    r"|\\(?:Device|SystemRoot)\\"
    r"|file://(?:/?[A-Za-z]:(?:\\\\|[\\/])|[^/\r\n\s\"',;:|<>?*]+/|/)"
    r"|(?<![A-Za-z0-9_])[A-Za-z]:(?:\\\\|[\\/])"
    r"|(?<!:)//[^/\r\n\s\"',;:|<>?*]+/"
    r"|(?<![A-Za-z0-9_])/(?:Users|home)/"
    r"|(?<![A-Za-z0-9_])/mnt/[a-z]/"
    r"|(?<![A-Za-z0-9_~])~(?:\\\\|[\\/])"
    r"|%[A-Za-z_][A-Za-z0-9_()]*%(?:\\\\|[\\/]))"
    + _DIR_SEGMENT
    + r"*"
    + _FINAL_SEGMENT,
    re.IGNORECASE,
)
_ENV_SCRUB_RE = re.compile(
    r"%(?:USERPROFILE|USERNAME|HOMEPATH|HOMEDRIVE|APPDATA|LOCALAPPDATA|TEMP|TMP|HOME"
    r"|COMPUTERNAME|USERDOMAIN|USERDNSDOMAIN|LOGONSERVER|ONEDRIVE|ONEDRIVECONSUMER"
    r"|ONEDRIVECOMMERCIAL|PUBLIC|PROGRAMDATA|SYSTEMROOT|WINDIR)%",
    re.IGNORECASE,
)
_MAC_SCRUB_RE = re.compile(
    r"(?<![0-9A-Fa-f:-])(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:-])"
)
_DOT_MAC_SCRUB_RE = re.compile(
    r"(?<![0-9A-Fa-f.])(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}(?![0-9A-Fa-f]|\.[0-9A-Fa-f])"
)
_BEARER_SCRUB_RE = re.compile(r"\bBearer[ \t]+[^\s,;)\"']+", re.IGNORECASE)
_SERIAL_SCRUB_RE = re.compile(
    r"\b(serial|api[_-]?key|token|password|passwd|secret)\s*[:=]\s*([^\s,;)\"'&]+)",
    re.IGNORECASE,
)


def _display_path(path: pathlib.Path) -> str:
    """Format a path relative to REPO_ROOT so logs never leak local usernames/directories."""
    try:
        return path.resolve().relative_to(REPO_ROOT.resolve()).as_posix()
    except ValueError:
        return path.name


def _scrub_home_dir(text: str) -> str:
    try:
        home_raw = str(pathlib.Path.home()).rstrip("\\/")
    except (OSError, RuntimeError):
        return text
    if len(home_raw) < 4:
        return text
    variants = [home_raw]
    for alt in (home_raw.replace("\\", "/"), home_raw.replace("\\", "\\\\")):
        if alt not in variants:
            variants.append(alt)
    cleaned = text
    for variant in variants:
        pat = re.compile(
            re.escape(variant) + rf"(?:{_PATH_SEP}{_DIR_SEGMENT}*{_FINAL_SEGMENT})?",
            re.IGNORECASE,
        )
        cleaned = pat.sub("<path>", cleaned)
    return cleaned


def _scrub_excerpt(text: str, *, limit: int = 300) -> str:
    src_dir = str(REPO_ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    try:
        from dualsense_bridge.doctor._scrub import scrub_pii_text

        cleaned = scrub_pii_text(text)
    except Exception:
        cleaned = _QUOTED_PATH_DQ_RE.sub('"<path>"', text)
        cleaned = _QUOTED_PATH_SQ_RE.sub("'<path>'", cleaned)
        cleaned = _PATH_SCRUB_RE.sub("<path>", cleaned)
        cleaned = _ENV_SCRUB_RE.sub("<path>", cleaned)
        cleaned = _scrub_home_dir(cleaned)
        cleaned = _MAC_SCRUB_RE.sub("<mac>", cleaned)
        cleaned = _DOT_MAC_SCRUB_RE.sub("<mac>", cleaned)
        cleaned = _BEARER_SCRUB_RE.sub("Bearer <redacted>", cleaned)
        cleaned = _SERIAL_SCRUB_RE.sub(r"\1=<redacted>", cleaned)
    cleaned = cleaned.replace("\r", " ").replace("\n", " ").strip()
    if len(cleaned) > limit:
        return cleaned[:limit] + "..."
    return cleaned


_LOCK_PIN_RE = re.compile(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?==([^\s;\\]+)")
_DEP_NAME_RE = re.compile(r"^\s*([A-Za-z0-9_.-]+)")


def _normalize_dist_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _parse_locked_pins(text: str) -> list[tuple[str, str]]:
    logical_lines: list[str] = []
    buf = ""
    for raw in text.splitlines():
        stripped = raw.strip()
        if (not stripped or stripped.startswith("#")) and not buf:
            continue
        if stripped.endswith("\\"):
            buf += stripped[:-1].strip() + " "
            continue
        logical_lines.append((buf + stripped).strip())
        buf = ""
    if buf.strip():
        logical_lines.append(buf.strip())
    pins: list[tuple[str, str]] = []
    for line in logical_lines:
        if not line or line.startswith(("#", "-")):
            continue
        code = line.split("#", 1)[0].strip()
        match = _LOCK_PIN_RE.match(code)
        if match:
            pins.append((match.group(1), match.group(2)))
    return pins


def _expected_direct_runtime_deps() -> list[str]:
    pyproject = REPO_ROOT / "pyproject.toml"
    if not pyproject.is_file():
        return []
    import tomllib

    data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    deps = data.get("project", {}).get("dependencies", [])
    out: list[str] = []
    for spec in deps if isinstance(deps, list) else ():
        if isinstance(spec, str):
            match = _DEP_NAME_RE.match(spec)
            if match:
                out.append(match.group(1))
    return out


def _verify_locked_runtime_versions(
    lock_path: pathlib.Path = REPO_ROOT / "requirements.lock",
) -> list[str]:
    """Verify installed runtime package versions match pinned versions in requirements.lock."""
    import importlib.metadata

    if _has_symlink_or_junction_component(lock_path):
        return [f"Refusing symlink or junction lockfile: {_display_path(lock_path)}"]
    if not lock_path.is_file():
        return [f"Missing lockfile: {_display_path(lock_path)}"]
    pins = _parse_locked_pins(lock_path.read_text(encoding="utf-8"))
    if not pins:
        return [f"Lockfile contains no pinned requirements: {_display_path(lock_path)}"]
    mismatches: list[str] = []
    pinned_norm: set[str] = set()
    for pkg_name, pinned_ver in pins:
        pinned_norm.add(_normalize_dist_name(pkg_name))
        try:
            installed = importlib.metadata.version(pkg_name)
        except importlib.metadata.PackageNotFoundError:
            mismatches.append(f"{pkg_name}: missing (expected {pinned_ver})")
            continue
        if installed != pinned_ver:
            mismatches.append(f"{pkg_name}: installed {installed} != locked {pinned_ver}")
    if lock_path.resolve() == (REPO_ROOT / "requirements.lock").resolve():
        for dep in _expected_direct_runtime_deps():
            if _normalize_dist_name(dep) not in pinned_norm:
                mismatches.append(f"{dep}: missing required runtime pin in requirements.lock")
    return mismatches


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


def _has_symlink_or_junction_component(path: pathlib.Path) -> bool:
    normalized = pathlib.Path(os.path.abspath(path))
    parts = normalized.parts
    if not parts:
        return True
    cursor = pathlib.Path(parts[0])
    for part in parts[1:]:
        cursor = cursor / part
        if _is_symlink_or_junction(cursor):
            return True
    return False


def _validate_repo_artifact(
    path: pathlib.Path, *, expected_suffix: str, require_repo_root: bool = True
) -> pathlib.Path:
    if _has_symlink_or_junction_component(path):
        raise ValueError(f"Refusing symlink or junction artifact path: {_display_path(path)}")
    resolved = path.resolve()
    if resolved.suffix.lower() != expected_suffix.lower():
        raise ValueError(
            f"Expected {expected_suffix} artifact path, got: {_display_path(resolved)}"
        )
    if require_repo_root and not resolved.is_relative_to(REPO_ROOT.resolve()):
        raise ValueError(f"Artifact path escapes repository root: {resolved.name}")
    return resolved


def _read_expected_version() -> str:
    init_file = REPO_ROOT / "src" / "dualsense_bridge" / "__init__.py"
    text = init_file.read_text(encoding="utf-8")
    match = re.search(r'^__version__\s*=\s*"([^"]+)"', text, re.MULTILINE)
    if not match:
        raise RuntimeError(f"Could not parse __version__ from {_display_path(init_file)}")
    return match.group(1)


def _draw_controller_glyph(draw: Any) -> None:
    """Draw a high-contrast PlayStation-inspired DualSense silhouette on a 256x256 canvas."""
    draw.rounded_rectangle((8, 8, 248, 248), radius=52, fill=(0, 112, 209, 255))
    draw.rounded_rectangle(
        (16, 16, 240, 240), radius=46, outline=(56, 189, 248, 255), width=6
    )
    draw.rounded_rectangle((88, 56, 168, 68), radius=6, fill=(125, 211, 252, 255))
    body_fill = (241, 245, 249, 255)
    body_outline = (11, 17, 32, 255)
    draw.rounded_rectangle(
        (54, 78, 202, 158), radius=34, fill=body_fill, outline=body_outline, width=5
    )
    draw.polygon(
        [(56, 116), (92, 148), (74, 202), (42, 192), (38, 146)],
        fill=body_fill,
        outline=body_outline,
    )
    draw.polygon(
        [(200, 116), (164, 148), (182, 202), (214, 192), (218, 146)],
        fill=body_fill,
        outline=body_outline,
    )
    draw.rounded_rectangle((96, 84, 160, 120), radius=8, fill=(15, 23, 42, 255))
    draw.rounded_rectangle((96, 126, 160, 152), radius=10, fill=(30, 41, 59, 255))
    draw.ellipse((86, 134, 116, 164), fill=(15, 23, 42, 255), outline=(56, 189, 248, 255), width=3)
    draw.ellipse(
        (140, 134, 170, 164), fill=(15, 23, 42, 255), outline=(56, 189, 248, 255), width=3
    )
    draw.rectangle((66, 102, 76, 128), fill=(15, 23, 42, 255))
    draw.rectangle((58, 110, 84, 120), fill=(15, 23, 42, 255))
    draw.ellipse((178, 96, 190, 108), fill=(16, 185, 129, 255))
    draw.ellipse((190, 108, 202, 120), fill=(244, 63, 94, 255))
    draw.ellipse((178, 120, 190, 132), fill=(59, 130, 246, 255))
    draw.ellipse((166, 108, 178, 120), fill=(217, 70, 239, 255))


def generate_app_icon(output_path: pathlib.Path = ICON_FILE) -> pathlib.Path:
    """Generate multi-resolution Windows .ico (16..256px) atomically using Pillow."""
    if _has_symlink_or_junction_component(output_path):
        raise ValueError(f"Refusing symlink or junction icon output: {_display_path(output_path)}")
    from PIL import Image, ImageDraw

    output_path.parent.mkdir(parents=True, exist_ok=True)
    if _has_symlink_or_junction_component(output_path):
        raise ValueError(f"Refusing symlink or junction icon output: {_display_path(output_path)}")
    canvas = Image.new("RGBA", (256, 256), (0, 0, 0, 0))
    _draw_controller_glyph(ImageDraw.Draw(canvas))
    tmp_path = output_path.parent / f".{output_path.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp"
    try:
        canvas.save(tmp_path, format="ICO", sizes=list(_ICON_SIZES))
        if _is_symlink_or_junction(output_path):
            raise ValueError(f"Refusing symlink icon target: {_display_path(output_path)}")
        os.replace(tmp_path, output_path)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise
    return output_path


def compute_sha256(path: pathlib.Path) -> str:
    """Compute lowercase hexadecimal SHA-256 checksum of a built artifact."""
    hasher = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def _ensure_pyinstaller_available() -> str:
    proc = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "PyInstaller", "--version"],
        capture_output=True, encoding="utf-8", errors="replace", check=False, timeout=20,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            "PyInstaller is not installed. Run: py -m pip install 'pyinstaller>=6.11.0'"
        )
    return proc.stdout.strip()


_CVE_2026_115557_MIN_PATCH: dict[tuple[int, int], int] = {
    (3, 11): 18,
    (3, 12): 16,
    (3, 13): 18,
    (3, 14): 10,
    (3, 15): 2,
}


def assert_safe_cpython_runtime(
    version_info: Sequence[int] | None = None,
) -> tuple[int, int, int]:
    """Fail closed if building standalone .exe with a CPython vulnerable to CVE-2026-115557."""
    raw = sys.version_info if version_info is None else version_info
    ver = (int(raw[0]), int(raw[1]), int(raw[2]))
    min_patch = _CVE_2026_115557_MIN_PATCH.get((ver[0], ver[1]))
    if min_patch is not None and ver[2] < min_patch:
        raise RuntimeError(
            f"Refusing to bundle CPython {ver[0]}.{ver[1]}.{ver[2]} affected by "
            f"CVE-2026-115557 (ssl compromised intermediate CA denylist); "
            f"requires CPython >= {ver[0]}.{ver[1]}.{min_patch}"
        )
    return ver


def write_release_legal_notices(
    dist_dir: pathlib.Path,
) -> tuple[pathlib.Path, pathlib.Path, pathlib.Path]:
    """Write companion LICENSE, NOTICE, and THIRD_PARTY_LICENSES.txt files alongside built .exe."""
    src_dir = str(REPO_ROOT / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from dualsense_bridge.legal import write_legal_bundle

    if _has_symlink_or_junction_component(dist_dir):
        raise ValueError(f"Refusing symlink or junction release dir: {_display_path(dist_dir)}")
    project_license = REPO_ROOT / "LICENSE"
    if _has_symlink_or_junction_component(project_license) or not project_license.is_file():
        raise FileNotFoundError(
            f"Project LICENSE missing or unsafe: {_display_path(project_license)}"
        )
    return write_legal_bundle(dist_dir, project_license=project_license)


def build_executable(
    *,
    onedir: bool = False,
    skip_icon: bool = False,
    python_version: Sequence[int] | None = None,
) -> pathlib.Path:
    """Run PyInstaller against dualsense_bridge.spec and return built .exe path."""
    assert_safe_cpython_runtime(python_version)
    mismatches = _verify_locked_runtime_versions()
    if mismatches:
        raise RuntimeError(
            "Installed runtime packages diverge from requirements.lock: " + "; ".join(mismatches)
        )
    spec_path = _validate_repo_artifact(SPEC_FILE, expected_suffix=".spec", require_repo_root=True)
    if not spec_path.is_file():
        raise FileNotFoundError(f"PyInstaller spec not found: {_display_path(spec_path)}")
    pyi_ver = _ensure_pyinstaller_available()
    print(f"[build] PyInstaller {pyi_ver} | mode={'onedir' if onedir else 'onefile'}", flush=True)
    if not skip_icon or not ICON_FILE.is_file():
        icon_out = generate_app_icon(ICON_FILE)
        print(f"[build] Generated multi-resolution icon: {_display_path(icon_out)}", flush=True)

    env = dict(os.environ)
    env["DUALSENSE_BUILD_MODE"] = "onedir" if onedir else "onefile"
    env.setdefault("PYTHONHASHSEED", "0")
    cmd = [
        sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean",
        "--distpath", str(REPO_ROOT / "dist"), "--workpath", str(REPO_ROOT / "build"),
        str(spec_path),
    ]
    proc = subprocess.run(  # noqa: S603
        cmd, cwd=REPO_ROOT, env=env, check=False, timeout=_PYINSTALLER_TIMEOUT_S
    )
    if proc.returncode != 0:
        raise RuntimeError(f"PyInstaller build failed with exit code {proc.returncode}")

    exe_path = _validate_repo_artifact(
        DIST_ONEDIR if onedir else DIST_ONEFILE, expected_suffix=".exe", require_repo_root=True
    )
    if not exe_path.is_file():
        raise FileNotFoundError(f"Expected built executable not found: {_display_path(exe_path)}")

    lic_out, notice_out, tpl_out = write_release_legal_notices(exe_path.parent)
    print(
        f"[build] Wrote companion release legal notices: "
        f"{_display_path(lic_out)}, {_display_path(notice_out)}, {_display_path(tpl_out)}",
        flush=True,
    )

    size_bytes = exe_path.stat().st_size
    digest = compute_sha256(exe_path)
    print(
        f"[build] Built {_display_path(exe_path)} "
        f"({size_bytes / (1024 * 1024):.2f} MiB, {size_bytes} bytes)\n[build] SHA-256: {digest}",
        flush=True,
    )
    return exe_path


def _isolated_smoke_env(data_dir: pathlib.Path) -> dict[str, str]:
    env = dict(os.environ)
    smoke_tmp = data_dir / "tmp"
    smoke_tmp.mkdir(parents=True, exist_ok=True)
    env["DUALSENSE_DATA_DIR"] = str(data_dir)
    env["TEMP"] = str(smoke_tmp)
    env["TMP"] = str(smoke_tmp)
    env["DUALSENSE_NO_BROWSER"] = "1"
    env["DUALSENSE_NO_PAUSE"] = "1"
    env["DUALSENSE_MOCK"] = "1"
    return env


def _run_cli_cmd(
    exe_path: pathlib.Path, args: Sequence[str], env: dict[str, str], timeout_s: float = 30.0
) -> subprocess.CompletedProcess[str]:
    cmd = [str(exe_path), *args]
    proc = _spawn_server_process(cmd, env)
    try:
        out, err = proc.communicate(timeout=timeout_s)
        return subprocess.CompletedProcess(cmd, proc.returncode, out, err)
    except BaseException:
        _terminate_process(proc)
        raise


def _verify_doctor_json(exe_path: pathlib.Path, env: dict[str, str]) -> None:
    res_doc = _run_cli_cmd(exe_path, ("doctor", "--json"), env)
    if res_doc.returncode != 0:
        raise AssertionError(
            f"doctor --json exited {res_doc.returncode}: err={_scrub_excerpt(res_doc.stderr)!r}"
        )
    doc_payload = json.loads(res_doc.stdout)
    rec_port = doc_payload.get("recommended_usbip_port")
    if rec_port != 3241:
        raise AssertionError(f"Unexpected doctor recommended_usbip_port: {rec_port!r}")
    items = doc_payload.get("items")
    if not isinstance(items, list) or len(items) < 6:
        item_desc = len(items) if isinstance(items, list) else type(items).__name__
        raise AssertionError(f"Unexpected doctor items count: {item_desc}")


def _verify_cli_subcommands(
    exe_path: pathlib.Path, env: dict[str, str], expected_version: str
) -> None:
    res_ver = _run_cli_cmd(exe_path, ("--version",), env)
    if res_ver.returncode != 0 or expected_version not in res_ver.stdout:
        raise AssertionError(
            f"--version failed (rc={res_ver.returncode}): "
            f"out={_scrub_excerpt(res_ver.stdout)!r}, err={_scrub_excerpt(res_ver.stderr)!r}"
        )
    _verify_doctor_json(exe_path, env)
    res_hid = _run_cli_cmd(exe_path, ("probe-hid",), env)
    if res_hid.returncode != 0 or "DualSense HID devices found:" not in res_hid.stdout:
        raise AssertionError(
            f"probe-hid failed (rc={res_hid.returncode}): "
            f"out={_scrub_excerpt(res_hid.stdout)!r}, err={_scrub_excerpt(res_hid.stderr)!r}"
        )


def _start_stderr_drain(proc: subprocess.Popen[str]) -> tuple[deque[str], threading.Thread | None]:
    err_tail: deque[str] = deque(maxlen=200)
    stderr = proc.stderr
    if stderr is None:
        return err_tail, None

    def _drain() -> None:
        with contextlib.suppress(OSError, ValueError):
            for raw in stderr:
                err_tail.append(raw.rstrip("\r\n"))

    thread = threading.Thread(target=_drain, daemon=True)
    thread.start()
    return err_tail, thread


def _drain_queue_nowait(out_q: queue.Queue[str | None]) -> None:
    while True:
        try:
            out_q.get_nowait()
        except queue.Empty:
            return


def _wait_for_server_url(
    proc: subprocess.Popen[str], timeout_s: float = 30.0
) -> tuple[str, list[str]]:
    stdout = proc.stdout
    if stdout is None:
        raise RuntimeError("Subprocess stdout pipe is not available")
    lines: deque[str] = deque(maxlen=200)
    out_q: queue.Queue[str | None] = queue.Queue(maxsize=256)
    discard_mode = threading.Event()
    err_tail, err_thread = _start_stderr_drain(proc)

    def _put_unless_discard(item: str | None) -> None:
        while not discard_mode.is_set():
            try:
                out_q.put(item, timeout=0.05)
                return
            except queue.Full:
                continue

    def _reader() -> None:
        try:
            with contextlib.suppress(OSError, ValueError):
                for raw in stdout:
                    if discard_mode.is_set():
                        continue
                    _put_unless_discard(raw.rstrip("\r\n"))
        finally:
            _put_unless_discard(None)

    reader_thread = threading.Thread(target=_reader, daemon=True)
    reader_thread.start()
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        remaining = max(0.05, deadline - time.monotonic())
        try:
            line = out_q.get(timeout=min(0.25, remaining))
        except queue.Empty:
            continue
        if line is None:
            break
        lines.append(line)
        match = _URL_RE.search(line)
        if match:
            discard_mode.set()
            _drain_queue_nowait(out_q)
            bound_port = int(match.group(1))
            if bound_port <= 0 or bound_port > 65535 or bound_port == _RUDESKTOP_PORT:
                raise AssertionError(
                    f"Server reported invalid/reserved port {bound_port}: {_scrub_excerpt(line)!r}"
                )
            return match.group(0), list(lines)

    discard_mode.set()
    _drain_queue_nowait(out_q)
    if proc.poll() is not None:
        reader_thread.join(timeout=0.5)
        if err_thread is not None:
            err_thread.join(timeout=0.2)
    raise AssertionError(
        f"Server did not report a bound URL within {timeout_s:.1f}s (rc={proc.poll()}). "
        f"stdout={_scrub_excerpt(' | '.join(list(lines)[-20:]))!r} "
        f"stderr={_scrub_excerpt(' | '.join(err_tail))!r}"
    )


async def _verify_static_assets(session: aiohttp.ClientSession, base_url: str) -> None:
    static_root = REPO_ROOT / "src" / "dualsense_bridge" / "web" / "static"
    discovered: list[str] = []
    for entry in sorted(static_root.iterdir()):
        if entry.is_file():
            discovered.append(entry.name)
        elif entry.is_dir():
            discovered.extend(
                f"{entry.name}/{child.name}"
                for child in sorted(entry.iterdir())
                if child.is_file()
            )
    if not discovered:
        raise AssertionError("No static assets found in src/dualsense_bridge/web/static")
    text_static = ("/", "/overlay", *(f"/static/{name}" for name in discovered))
    for path in text_static:
        async with session.get(f"{base_url}{path}") as resp:
            if resp.status != 200 or not await resp.text():
                raise AssertionError(f"GET {path} failed: status={resp.status}")

    async with session.get(f"{base_url}/favicon.ico") as fav_resp:
        if fav_resp.status != 200 or not await fav_resp.read():
            raise AssertionError(f"GET /favicon.ico failed: status={fav_resp.status}")


async def _verify_static_and_catalog_routes(
    session: aiohttp.ClientSession, base_url: str
) -> str:
    await _verify_static_assets(session, base_url)
    async with session.get(f"{base_url}/api/state") as resp:
        state_json = await resp.json()
        csrf_token = str(state_json.get("data", {}).get("csrf_token", ""))
        if (
            resp.status != 200
            or not state_json.get("ok")
            or not state_json["data"]["is_mock"]
            or len(csrf_token) < 32
        ):
            raise AssertionError(f"Unexpected /api/state response: status={resp.status}")

    async with session.get(f"{base_url}/api/profiles") as resp:
        prof_json = await resp.json()
        if (
            resp.status != 200
            or not prof_json["data"]["profiles"]
            or not prof_json["data"]["games"]
        ):
            raise AssertionError(f"GET /api/profiles failed: status={resp.status}")

    async with session.get(f"{base_url}/api/mods/catalog") as resp:
        mods_json = await resp.json()
        if resp.status != 200 or not mods_json["data"]["mods"]:
            raise AssertionError(f"GET /api/mods/catalog failed: status={resp.status}")

    for extra_api in (
        "/api/games/scan",
        "/api/buyers-guide",
        "/api/doctor",
        "/api/health-lab/summary",
        "/api/controllers",
        "/api/wiretap/events",
    ):
        async with session.get(f"{base_url}{extra_api}") as resp:
            payload = await resp.json()
            if resp.status != 200 or not payload.get("ok"):
                raise AssertionError(f"GET {extra_api} failed: status={resp.status}")
    return csrf_token


async def _await_ws_pong(
    ws: aiohttp.ClientWebSocketResponse, timeout_s: float = 5.0
) -> None:
    import aiohttp

    deadline = time.monotonic() + timeout_s
    drained = 0
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0.0:
            break
        try:
            msg = await ws.receive(timeout=remaining)
        except TimeoutError:
            break
        if msg.type == aiohttp.WSMsgType.TEXT:
            if msg.data == "pong":
                return
            drained += 1
            continue
        if msg.type in (
            aiohttp.WSMsgType.CLOSED,
            aiohttp.WSMsgType.CLOSING,
            aiohttp.WSMsgType.ERROR,
        ):
            raise AssertionError(f"WebSocket closed before 'pong': {msg.type}")
    raise AssertionError(
        f"Timed out waiting for WebSocket 'pong' within {timeout_s:.1f}s (drained {drained} frames)"
    )


async def _verify_csrf_and_ws(
    session: aiohttp.ClientSession, base_url: str, csrf_token: str
) -> None:
    async with session.post(
        f"{base_url}/api/output",
        json={"lightbar_rgb": [0, 112, 209]},
        headers={"Origin": base_url},
    ) as unauth_resp:
        if unauth_resp.status != 403:
            raise AssertionError(
                f"Expected 403 on unauthenticated POST /api/output, got {unauth_resp.status}"
            )

    async with session.post(
        f"{base_url}/api/output",
        json={"lightbar_rgb": [0, 112, 209]},
        headers={"Origin": base_url, _CSRF_HEADER: csrf_token},
    ) as auth_resp:
        auth_json = await auth_resp.json()
        if auth_resp.status != 200 or not auth_json.get("ok"):
            raise AssertionError(f"Authenticated POST /api/output failed: {auth_resp.status}")

    ws_url = base_url.replace("http://", "ws://", 1) + "/ws"
    async with session.ws_connect(ws_url, headers={"Origin": base_url}) as ws:
        frame = await ws.receive_json(timeout=5.0)
        if frame.get("type") != "telemetry" or not frame.get("data", {}).get("is_mock"):
            raise AssertionError("Unexpected WebSocket telemetry frame")
        await ws.send_str("ping")
        await _await_ws_pong(ws, timeout_s=5.0)


async def _verify_live_http_and_ws(base_url: str) -> None:
    import aiohttp

    timeout = aiohttp.ClientTimeout(total=15.0)
    async with aiohttp.ClientSession(timeout=timeout) as session:
        csrf_token = await _verify_static_and_catalog_routes(session, base_url)
        await _verify_csrf_and_ws(session, base_url, csrf_token)


def _spawn_server_process(
    cmd: Sequence[str], env: dict[str, str]
) -> subprocess.Popen[str]:
    flags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) if sys.platform == "win32" else 0
    return subprocess.Popen(  # noqa: S603
        list(cmd),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        encoding="utf-8",
        errors="replace",
        creationflags=flags,
    )


def _resolve_taskkill_path() -> pathlib.Path | None:
    sys_root_raw = os.environ.get("SYSTEMROOT", "").strip()
    if (
        not sys_root_raw
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in sys_root_raw)
        or sys_root_raw.startswith(_UNC_OR_DEVICE_PREFIXES)
        or not _LOCAL_DRIVE_PREFIX_RE.match(sys_root_raw)
        or ":" in sys_root_raw[2:]
        or ".." in sys_root_raw.replace("\\", "/").split("/")
    ):
        return None
    sys_root = pathlib.Path(sys_root_raw)
    sys32 = sys_root / "System32"
    candidate = sys32 / "taskkill.exe"
    if (
        _has_symlink_or_junction_component(candidate)
        or not sys_root.is_dir()
        or not candidate.is_file()
    ):
        return None
    return candidate


def _run_taskkill(taskkill: pathlib.Path, pid: int, *, force: bool) -> None:
    cmd = [str(taskkill), "/PID", str(pid), "/T"]
    if force:
        cmd.append("/F")
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        subprocess.run(  # noqa: S603
            cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False, timeout=10,
        )


def _kill_process_tree_win32(proc: subprocess.Popen[str]) -> None:
    taskkill = _resolve_taskkill_path()
    if taskkill is not None:
        _run_taskkill(taskkill, proc.pid, force=False)
        with contextlib.suppress(subprocess.TimeoutExpired, OSError):
            proc.wait(timeout=1.5)
        if proc.poll() is None:
            _run_taskkill(taskkill, proc.pid, force=True)
            with contextlib.suppress(subprocess.TimeoutExpired, OSError):
                proc.wait(timeout=2.0)
    if proc.poll() is None:
        with contextlib.suppress(OSError):
            proc.kill()
        with contextlib.suppress(subprocess.TimeoutExpired, OSError):
            proc.wait(timeout=5.0)


def _request_http_shutdown(base_url: str) -> None:
    parsed = urlparse(base_url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port
    if port is None or port == _RUDESKTOP_PORT:
        return
    origin = f"http://{host}:{port}"
    with contextlib.suppress(
        OSError, http.client.HTTPException, ValueError, AttributeError, TypeError
    ):
        conn = http.client.HTTPConnection(host, port, timeout=2.0)
        try:
            conn.request("GET", "/api/state", headers={"Origin": origin, "Connection": "close"})
            resp = conn.getresponse()
            doc = json.loads(resp.read(262_144).decode("utf-8"))
            data = doc.get("data") if isinstance(doc, dict) else None
            token = data.get("csrf_token", "") if isinstance(data, dict) else ""
        finally:
            conn.close()
        if not isinstance(token, str) or not token:
            return
        conn2 = http.client.HTTPConnection(host, port, timeout=2.0)
        try:
            conn2.request(
                "POST",
                "/api/shutdown",
                body=b"{}",
                headers={
                    "Origin": origin,
                    "Content-Type": "application/json",
                    _CSRF_HEADER: token,
                    "Connection": "close",
                },
            )
            conn2.getresponse().read(4096)
        finally:
            conn2.close()


def _try_graceful_terminate(
    proc: subprocess.Popen[str], *, base_url: str | None = None
) -> bool:
    if base_url:
        _request_http_shutdown(base_url)
        with contextlib.suppress(subprocess.TimeoutExpired, OSError):
            proc.wait(timeout=3.0)
        if proc.poll() is not None:
            return True
    if sys.platform == "win32":
        sig = getattr(signal, "CTRL_BREAK_EVENT", None)
        if isinstance(sig, int):
            with contextlib.suppress(OSError, ValueError, AttributeError):
                proc.send_signal(sig)
            with contextlib.suppress(subprocess.TimeoutExpired, OSError):
                proc.wait(timeout=3.0)
            if proc.poll() is not None:
                return True
    return proc.poll() is not None


def _terminate_process(
    proc: subprocess.Popen[str], *, base_url: str | None = None
) -> None:
    try:
        if proc.poll() is not None:
            return
        if _try_graceful_terminate(proc, base_url=base_url):
            return
        if sys.platform == "win32":
            _kill_process_tree_win32(proc)
            return
        with contextlib.suppress(OSError):
            proc.terminate()
        try:
            proc.wait(timeout=8.0)
        except subprocess.TimeoutExpired:
            with contextlib.suppress(OSError):
                proc.kill()
            with contextlib.suppress(subprocess.TimeoutExpired, OSError):
                proc.wait(timeout=5.0)
    finally:
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                with contextlib.suppress(OSError):
                    stream.close()


async def _verify_zero_arg_ready(base_url: str) -> None:
    import aiohttp

    timeout = aiohttp.ClientTimeout(total=10.0)
    async with aiohttp.ClientSession(timeout=timeout) as session:
        async with session.get(f"{base_url}/") as idx_resp:
            if idx_resp.status != 200 or not await idx_resp.text():
                raise AssertionError(f"Zero-arg GET / failed: status={idx_resp.status}")
        async with session.get(f"{base_url}/api/state") as state_resp:
            payload = await state_resp.json()
            if state_resp.status != 200 or not payload.get("ok"):
                raise AssertionError(f"Zero-arg GET /api/state failed: status={state_resp.status}")


def _verify_zero_arg_frozen_launch(exe_path: pathlib.Path, env: dict[str, str]) -> None:
    """Verify frozen double-click (zero-arg) default to `serve` and clean error when port busy."""
    blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    we_bound_8765 = False
    try:
        try:
            if sys.platform == "win32" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                blocker.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            blocker.bind(("127.0.0.1", 8765))
            blocker.listen(1)
            we_bound_8765 = True
        except OSError:
            we_bound_8765 = False

        if we_bound_8765:
            res_busy = _run_cli_cmd(exe_path, (), env, timeout_s=25.0)
            if res_busy.returncode == 0 or "Could not bind Web UI" not in res_busy.stderr:
                raise AssertionError(
                    f"Zero-arg port-busy check failed (rc={res_busy.returncode}): "
                    f"out={_scrub_excerpt(res_busy.stdout)!r}, "
                    f"err={_scrub_excerpt(res_busy.stderr)!r}"
                )
    finally:
        blocker.close()

    if not we_bound_8765:
        print("[smoke] Port 8765 externally busy; skipped zero-arg live bind check.", flush=True)
        return

    print("[smoke] Verifying zero-arg double-click frozen launch on 127.0.0.1:8765...", flush=True)
    proc = _spawn_server_process([str(exe_path)], env)
    base_url: str | None = None
    try:
        base_url, _lines = _wait_for_server_url(proc, timeout_s=30.0)
        asyncio.run(_verify_zero_arg_ready(base_url))
    finally:
        _terminate_process(proc, base_url=base_url)


def run_smoke_tests(exe_path: pathlib.Path, *, require_repo_root: bool = True) -> None:
    """Execute full CLI, HTTP, CSRF, bundled-asset, and WebSocket smoke suite on built .exe."""
    validated_exe = _validate_repo_artifact(
        exe_path, expected_suffix=".exe", require_repo_root=require_repo_root
    )
    if not validated_exe.is_file():
        raise FileNotFoundError(f"Executable not found: {_display_path(validated_exe)}")
    expected_version = _read_expected_version()
    with tempfile.TemporaryDirectory(
        prefix="dualsense_exe_smoke_", ignore_cleanup_errors=True
    ) as tmp_dir:
        env = _isolated_smoke_env(pathlib.Path(tmp_dir))
        print(f"[smoke] Testing CLI subcommands on {_display_path(validated_exe)}...", flush=True)
        _verify_cli_subcommands(validated_exe, env, expected_version)
        print("[smoke] Starting live serve --mock --port 0 --udp-port 0...", flush=True)
        serve_cmd = [
            str(validated_exe), "serve", "--mock", "--port", "0", "--udp-port", "0", "--no-browser",
        ]
        proc = _spawn_server_process(serve_cmd, env)
        base_url: str | None = None
        try:
            base_url, _lines = _wait_for_server_url(proc, timeout_s=30.0)
            print(f"[smoke] Server listening at {base_url}; verifying HTTP/CSRF/WS...", flush=True)
            asyncio.run(_verify_live_http_and_ws(base_url))
        finally:
            _terminate_process(proc, base_url=base_url)
        _verify_zero_arg_frozen_launch(validated_exe, env)
        print("[smoke] All standalone .exe smoke checks PASSED!", flush=True)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Build and smoke-test DS5SenseLink.exe")
    parser.add_argument(
        "--onedir", action="store_true",
        help="Build onedir bundle (dist/DS5SenseLink/DS5SenseLink.exe) instead of onefile",
    )
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument("--skip-smoke", action="store_true", help="Skip smoke tests")
    mode_group.add_argument("--smoke-only", action="store_true", help="Smoke-test existing binary")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    exe_path = DIST_ONEDIR if args.onedir else DIST_ONEFILE
    try:
        if not args.smoke_only:
            exe_path = build_executable(onedir=bool(args.onedir))
        if not args.skip_smoke:
            run_smoke_tests(exe_path)
        return 0
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr, flush=True)
        return 130
    except Exception as exc:
        print(f"ERROR: {_scrub_excerpt(str(exc))}", file=sys.stderr, flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
