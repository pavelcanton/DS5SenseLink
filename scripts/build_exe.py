"""Reproducible Windows standalone .exe builder and automated live smoke test."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import hashlib
import json
import os
import pathlib
import queue
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections import deque
from collections.abc import Sequence
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    import aiohttp

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC_FILE = REPO_ROOT / "dualsense_bridge.spec"
ICON_FILE = REPO_ROOT / "build" / "dualsense_bridge.ico"
DIST_ONEFILE = REPO_ROOT / "dist" / "DualSenseBridge.exe"
DIST_ONEDIR = REPO_ROOT / "dist" / "DualSenseBridge" / "DualSenseBridge.exe"

_ICON_SIZES: tuple[tuple[int, int], ...] = (
    (16, 16),
    (32, 32),
    (48, 48),
    (64, 64),
    (128, 128),
    (256, 256),
)
_URL_RE = re.compile(r"http://127\.0\.0\.1:(\d+)")
_CSRF_HEADER = "X-CSRF-Token"
_PYINSTALLER_TIMEOUT_S = 600
_NEXT_PATH_OR_FLAG = (
    r"(?:[A-Za-z]:[\\/]|\\\\|\\(?:Device|SystemRoot|\?\?)\\|/(?:Users|home)/|%[A-Za-z_]|--?)"
)
_PROSE_STOPWORDS = r"(?:and|or|in|on|at|to|for|from|with|by|is|was|are|not|of|the|as|if|when)\b"
_ATOM_CHAR = r"[^\s\\/\r\n\"',;:|<>?*()]"
_BALANCED_PAREN = r"\([^\r\n\\/\"',;:|<>?*()]+\)"
_SEG_UNIT = rf"(?:{_ATOM_CHAR}|{_BALANCED_PAREN})+"
_DIR_SEGMENT = rf"(?:{_SEG_UNIT}(?:[ \t]+(?!{_NEXT_PATH_OR_FLAG}){_SEG_UNIT})*[\\/])"
_NO_EXT_WORD = rf"(?!{_NEXT_PATH_OR_FLAG})(?:[^\s\\/\r\n\"',;:|<>?*().]|{_BALANCED_PAREN})+"
_EXT_WORD = rf"(?:{_ATOM_CHAR}|{_BALANCED_PAREN})*\.[A-Za-z0-9]{{1,10}}(?=$|[\s\"',;:|<>?*().,;])"
_EXT_PATTERN = rf"(?:{_NO_EXT_WORD}[ \t]+){{0,5}}{_EXT_WORD}"
_TAIL_WORD = rf"(?!{_PROSE_STOPWORDS})(?!{_NEXT_PATH_OR_FLAG}){_SEG_UNIT}"
_FINAL_SEGMENT = rf"(?:{_EXT_PATTERN}|{_SEG_UNIT}(?:[ \t]+{_TAIL_WORD}){{0,3}})?"
_QUOTED_PATH_RE = re.compile(
    r'(?P<q>["\'])(?:\\\\[?.]\\[^\r\n"\']+|\\\\[^\\\r\n"\'\s]+\\[^\r\n"\']+'
    r'|\\(?:Device|SystemRoot|\?\?)\\[^\r\n"\']+|[A-Za-z]:[\\/][^\r\n"\']+'
    r'|/(?:Users|home)/[^\r\n"\']+)(?P=q)',
    re.IGNORECASE,
)
_PATH_SCRUB_RE = re.compile(
    r"(?:\\\\[?.]\\(?:UNC\\[^\\\r\n\s\"',;:|<>?*]+\\|[A-Za-z]:[\\/])?"
    r"|\\\\[^\\\r\n\s\"',;:|<>?*]+\\"
    r"|\\\?\?\\(?:UNC\\[^\\\r\n\s\"',;:|<>?*]+\\|[A-Za-z]:[\\/])?"
    r"|\\(?:Device|SystemRoot)\\"
    r"|(?<![A-Za-z0-9_])[A-Za-z]:[\\/]"
    r"|(?<![A-Za-z0-9_])/(?:Users|home)/)"
    + _DIR_SEGMENT
    + r"*"
    + _FINAL_SEGMENT,
    re.IGNORECASE,
)
_MAC_SCRUB_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b")
_SERIAL_SCRUB_RE = re.compile(r"\b(serial=)([^\s,)]+)", re.IGNORECASE)


def _display_path(path: pathlib.Path) -> str:
    """Format a path relative to REPO_ROOT so logs never leak local usernames/directories."""
    try:
        return path.resolve().relative_to(REPO_ROOT.resolve()).as_posix()
    except ValueError:
        return path.name


def _scrub_excerpt(text: str, *, limit: int = 300) -> str:
    cleaned = _MAC_SCRUB_RE.sub("<mac>", text)
    cleaned = _SERIAL_SCRUB_RE.sub(r"\1<redacted>", cleaned)
    cleaned = _QUOTED_PATH_RE.sub(lambda m: f"{m.group('q')}<path>{m.group('q')}", cleaned)
    cleaned = _PATH_SCRUB_RE.sub("<path>", cleaned)
    cleaned = cleaned.replace("\r", " ").replace("\n", " ").strip()
    if len(cleaned) > limit:
        return cleaned[:limit] + "..."
    return cleaned


def _validate_repo_artifact(
    path: pathlib.Path, *, expected_suffix: str, require_repo_root: bool = True
) -> pathlib.Path:
    if path.is_symlink():
        raise ValueError(f"Refusing symlink artifact path: {_display_path(path)}")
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
    """Generate multi-resolution Windows .ico (16..256px) using Pillow."""
    from PIL import Image, ImageDraw

    output_path.parent.mkdir(parents=True, exist_ok=True)
    canvas = Image.new("RGBA", (256, 256), (0, 0, 0, 0))
    draw = ImageDraw.Draw(canvas)
    _draw_controller_glyph(draw)
    canvas.save(output_path, format="ICO", sizes=list(_ICON_SIZES))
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
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=20,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            "PyInstaller is not installed. Run: py -m pip install 'pyinstaller>=6.11.0'"
        )
    return proc.stdout.strip()


def build_executable(*, onedir: bool = False, skip_icon: bool = False) -> pathlib.Path:
    """Run PyInstaller against dualsense_bridge.spec and return built .exe path."""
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
    dist_dir = REPO_ROOT / "dist"
    work_dir = REPO_ROOT / "build"
    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--distpath",
        str(dist_dir),
        "--workpath",
        str(work_dir),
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

    size_bytes = exe_path.stat().st_size
    digest = compute_sha256(exe_path)
    print(
        f"[build] Built {_display_path(exe_path)} "
        f"({size_bytes / (1024 * 1024):.2f} MiB, {size_bytes} bytes)",
        flush=True,
    )
    print(f"[build] SHA-256: {digest}", flush=True)
    return exe_path


def _isolated_smoke_env(data_dir: pathlib.Path) -> dict[str, str]:
    env = dict(os.environ)
    env["DUALSENSE_DATA_DIR"] = str(data_dir)
    env["DUALSENSE_NO_BROWSER"] = "1"
    env["DUALSENSE_NO_PAUSE"] = "1"
    env["DUALSENSE_MOCK"] = "1"
    return env


def _run_cli_cmd(
    exe_path: pathlib.Path, args: Sequence[str], env: dict[str, str], timeout_s: float = 30.0
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        [str(exe_path), *args],
        env=env,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=timeout_s,
    )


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


def _wait_for_server_url(
    proc: subprocess.Popen[str], timeout_s: float = 30.0
) -> tuple[str, list[str]]:
    stdout = proc.stdout
    if stdout is None:
        raise RuntimeError("Subprocess stdout pipe is not available")
    lines: list[str] = []
    out_q: queue.Queue[str | None] = queue.Queue()
    err_tail, err_thread = _start_stderr_drain(proc)

    def _reader() -> None:
        with contextlib.suppress(OSError, ValueError):
            for raw in stdout:
                out_q.put(raw.rstrip("\r\n"))
        out_q.put(None)

    threading.Thread(target=_reader, daemon=True).start()
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        remaining = max(0.05, deadline - time.monotonic())
        try:
            line = out_q.get(timeout=min(0.25, remaining))
        except queue.Empty:
            if proc.poll() is not None:
                break
            continue
        if line is None:
            break
        lines.append(line)
        match = _URL_RE.search(line)
        if match:
            if int(match.group(1)) <= 0:
                raise AssertionError(f"Server reported invalid port 0: {_scrub_excerpt(line)!r}")
            return match.group(0), lines

    if proc.poll() is not None and err_thread is not None:
        err_thread.join(timeout=0.2)
    raise AssertionError(
        f"Server did not report a bound URL within {timeout_s:.1f}s (rc={proc.poll()}). "
        f"stdout={_scrub_excerpt(' | '.join(lines[-20:]))!r} "
        f"stderr={_scrub_excerpt(' | '.join(err_tail))!r}"
    )


async def _verify_static_assets(session: aiohttp.ClientSession, base_url: str) -> None:
    text_static = (
        "/",
        "/static/favicon.svg",
        "/static/app.js",
        "/static/panels.js",
        "/static/catalog_ui.js",
        "/static/styles.css",
    )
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

    for extra_api in ("/api/games/scan", "/api/buyers-guide", "/api/doctor"):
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
    if not sys_root_raw or "\x00" in sys_root_raw:
        return None
    sys_root = pathlib.Path(sys_root_raw)
    if not sys_root.is_absolute() or not sys_root.is_dir():
        return None
    candidate = sys_root / "System32" / "taskkill.exe"
    return candidate if candidate.is_file() else None


def _terminate_process(proc: subprocess.Popen[str]) -> None:
    try:
        if proc.poll() is not None:
            return
        if sys.platform == "win32":
            with contextlib.suppress(OSError):
                proc.send_signal(signal.CTRL_BREAK_EVENT)
            try:
                proc.wait(timeout=6.0)
                return
            except subprocess.TimeoutExpired:
                taskkill = _resolve_taskkill_path()
                if taskkill is not None:
                    subprocess.run(  # noqa: S603
                        [str(taskkill), "/PID", str(proc.pid), "/T", "/F"],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        check=False,
                        timeout=10,
                    )
                else:
                    proc.kill()
                proc.wait(timeout=5.0)
                return
        proc.terminate()
        try:
            proc.wait(timeout=8.0)
        except subprocess.TimeoutExpired:
            proc.kill()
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

        res_busy = subprocess.run(  # noqa: S603
            [str(exe_path)],
            env=env,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=25,
        )
        if res_busy.returncode == 0 or "Could not bind Web UI" not in res_busy.stderr:
            raise AssertionError(
                f"Zero-arg port-busy check failed (rc={res_busy.returncode}): "
                f"out={_scrub_excerpt(res_busy.stdout)!r}, err={_scrub_excerpt(res_busy.stderr)!r}"
            )
    finally:
        blocker.close()

    if not we_bound_8765:
        print("[smoke] Port 8765 externally busy; skipped zero-arg live bind check.", flush=True)
        return

    print("[smoke] Verifying zero-arg double-click frozen launch on 127.0.0.1:8765...", flush=True)
    proc = _spawn_server_process([str(exe_path)], env)
    try:
        base_url, _lines = _wait_for_server_url(proc, timeout_s=30.0)
        asyncio.run(_verify_zero_arg_ready(base_url))
    finally:
        _terminate_process(proc)


def run_smoke_tests(exe_path: pathlib.Path, *, require_repo_root: bool = True) -> None:
    """Execute full CLI, HTTP, CSRF, bundled-asset, and WebSocket smoke suite on built .exe."""
    validated_exe = _validate_repo_artifact(
        exe_path, expected_suffix=".exe", require_repo_root=require_repo_root
    )
    if not validated_exe.is_file():
        raise FileNotFoundError(
            f"Executable not found for smoke test: {_display_path(validated_exe)}"
        )
    expected_version = _read_expected_version()
    with tempfile.TemporaryDirectory(prefix="dualsense_exe_smoke_") as tmp_dir:
        env = _isolated_smoke_env(pathlib.Path(tmp_dir))
        print(f"[smoke] Testing CLI subcommands on {_display_path(validated_exe)}...", flush=True)
        _verify_cli_subcommands(validated_exe, env, expected_version)

        print(
            "[smoke] Starting live serve --mock --port 0 --udp-port 0 --no-browser...",
            flush=True,
        )
        proc = _spawn_server_process(
            [
                str(validated_exe),
                "serve",
                "--mock",
                "--port",
                "0",
                "--udp-port",
                "0",
                "--no-browser",
            ],
            env,
        )
        try:
            base_url, _lines = _wait_for_server_url(proc, timeout_s=30.0)
            print(f"[smoke] Server listening at {base_url}; verifying HTTP/CSRF/WS...", flush=True)
            asyncio.run(_verify_live_http_and_ws(base_url))
        finally:
            _terminate_process(proc)
        _verify_zero_arg_frozen_launch(validated_exe, env)
        print("[smoke] All standalone .exe smoke checks PASSED!", flush=True)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Build and smoke-test standalone Windows DualSenseBridge.exe"
    )
    parser.add_argument(
        "--onedir",
        action="store_true",
        help="Build onedir bundle (dist/DualSenseBridge/DualSenseBridge.exe) instead of onefile",
    )
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--skip-smoke",
        action="store_true",
        help="Skip live executable smoke tests after building",
    )
    mode_group.add_argument(
        "--smoke-only",
        action="store_true",
        help="Skip building and run live smoke tests against existing dist binary",
    )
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
