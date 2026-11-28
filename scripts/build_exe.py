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
from collections.abc import Sequence
from typing import Any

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


def _read_expected_version() -> str:
    init_file = REPO_ROOT / "src" / "dualsense_bridge" / "__init__.py"
    text = init_file.read_text(encoding="utf-8")
    match = re.search(r'^__version__\s*=\s*"([^"]+)"', text, re.MULTILINE)
    if not match:
        raise RuntimeError(f"Could not parse __version__ from {init_file}")
    return match.group(1)


def _draw_controller_glyph(draw: Any) -> None:
    """Draw a high-contrast PlayStation-inspired DualSense silhouette on a 256x256 canvas."""
    # Outer PlayStation blue badge + deep slate border
    draw.rounded_rectangle((8, 8, 248, 248), radius=52, fill=(0, 112, 209, 255))
    draw.rounded_rectangle(
        (16, 16, 240, 240), radius=46, outline=(56, 189, 248, 255), width=6
    )
    # Top lightbar glow accent
    draw.rounded_rectangle((88, 56, 168, 68), radius=6, fill=(125, 211, 252, 255))
    # DualSense white shell: center body + left/right sculpted grips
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
    # Dark lower bridge + touchpad
    draw.rounded_rectangle((96, 84, 160, 120), radius=8, fill=(15, 23, 42, 255))
    draw.rounded_rectangle((96, 126, 160, 152), radius=10, fill=(30, 41, 59, 255))
    # Dual analog sticks
    draw.ellipse((86, 134, 116, 164), fill=(15, 23, 42, 255), outline=(56, 189, 248, 255), width=3)
    draw.ellipse(
        (140, 134, 170, 164), fill=(15, 23, 42, 255), outline=(56, 189, 248, 255), width=3
    )
    # Left D-pad cross
    draw.rectangle((66, 102, 76, 128), fill=(15, 23, 42, 255))
    draw.rectangle((58, 110, 84, 120), fill=(15, 23, 42, 255))
    # Right 4-action cluster accents (Triangle/Circle/Cross/Square colors)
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
    pyi_ver = _ensure_pyinstaller_available()
    print(f"[build] PyInstaller {pyi_ver} | mode={'onedir' if onedir else 'onefile'}", flush=True)
    if not skip_icon or not ICON_FILE.is_file():
        icon_out = generate_app_icon(ICON_FILE)
        print(f"[build] Generated multi-resolution icon: {icon_out}", flush=True)

    env = dict(os.environ)
    env["DUALSENSE_BUILD_MODE"] = "onedir" if onedir else "onefile"
    cmd = [sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", str(SPEC_FILE)]
    proc = subprocess.run(cmd, cwd=REPO_ROOT, env=env, check=False)  # noqa: S603
    if proc.returncode != 0:
        raise RuntimeError(f"PyInstaller build failed with exit code {proc.returncode}")

    exe_path = DIST_ONEDIR if onedir else DIST_ONEFILE
    if not exe_path.is_file():
        raise FileNotFoundError(f"Expected built executable not found: {exe_path}")

    size_bytes = exe_path.stat().st_size
    digest = compute_sha256(exe_path)
    print(
        f"[build] Built {exe_path} ({size_bytes / (1024 * 1024):.2f} MiB, {size_bytes} bytes)",
        flush=True,
    )
    print(f"[build] SHA-256: {digest}", flush=True)
    return exe_path


def _isolated_smoke_env(data_dir: pathlib.Path) -> dict[str, str]:
    env = dict(os.environ)
    env["DUALSENSE_DATA_DIR"] = str(data_dir)
    env["DUALSENSE_NO_BROWSER"] = "1"
    env["DUALSENSE_NO_PAUSE"] = "1"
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
            f"doctor --json exited {res_doc.returncode}: err={res_doc.stderr!r}"
        )
    doc_payload = json.loads(res_doc.stdout)
    if doc_payload.get("recommended_usbip_port") != 3241:
        raise AssertionError(f"Unexpected doctor recommended_usbip_port: {doc_payload!r}")
    items = doc_payload.get("items")
    if not isinstance(items, list) or len(items) < 6:
        raise AssertionError(f"Unexpected doctor items payload: {items!r}")


def _verify_cli_subcommands(
    exe_path: pathlib.Path, env: dict[str, str], expected_version: str
) -> None:
    res_ver = _run_cli_cmd(exe_path, ("--version",), env)
    if res_ver.returncode != 0 or expected_version not in res_ver.stdout:
        raise AssertionError(
            f"--version failed (rc={res_ver.returncode}): "
            f"out={res_ver.stdout!r}, err={res_ver.stderr!r}"
        )
    _verify_doctor_json(exe_path, env)
    res_hid = _run_cli_cmd(exe_path, ("probe-hid",), env)
    if res_hid.returncode != 0 or "DualSense HID devices found:" not in res_hid.stdout:
        raise AssertionError(
            f"probe-hid failed (rc={res_hid.returncode}): "
            f"out={res_hid.stdout!r}, err={res_hid.stderr!r}"
        )


def _wait_for_server_url(
    proc: subprocess.Popen[str], timeout_s: float = 30.0
) -> tuple[str, list[str]]:
    stdout = proc.stdout
    if stdout is None:
        raise RuntimeError("Subprocess stdout pipe is not available")
    lines: list[str] = []
    out_q: queue.Queue[str | None] = queue.Queue()

    def _reader() -> None:
        for raw in stdout:
            out_q.put(raw.rstrip("\r\n"))
        out_q.put(None)

    thread = threading.Thread(target=_reader, daemon=True)
    thread.start()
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
            port = int(match.group(1))
            if port <= 0:
                raise AssertionError(f"Server reported invalid port 0 in line: {line!r}")
            return match.group(0), lines
    stderr_text = proc.stderr.read() if proc.stderr is not None else ""
    raise AssertionError(
        f"Server did not report a bound URL within {timeout_s:.0f}s "
        f"(rc={proc.poll()}). stdout={lines!r} stderr={stderr_text!r}"
    )


async def _verify_static_and_catalog_routes(
    session: aiohttp.ClientSession, base_url: str
) -> str:
    static_paths = (
        "/",
        "/favicon.ico",
        "/static/app.js",
        "/static/panels.js",
        "/static/catalog_ui.js",
        "/static/styles.css",
    )
    for path in static_paths:
        async with session.get(f"{base_url}{path}") as resp:
            body = await resp.text()
            if resp.status != 200 or not body:
                raise AssertionError(f"GET {path} failed: status={resp.status}")

    async with session.get(f"{base_url}/api/state") as resp:
        if resp.status != 200:
            raise AssertionError(f"GET /api/state failed: {resp.status}")
        state_json = await resp.json()
        csrf_token = str(state_json["data"]["csrf_token"])
        if not state_json["ok"] or not state_json["data"]["is_mock"] or len(csrf_token) < 32:
            raise AssertionError(f"Unexpected /api/state payload: {state_json!r}")

    async with session.get(f"{base_url}/api/profiles") as resp:
        prof_json = await resp.json()
        if (
            resp.status != 200
            or not prof_json["data"]["profiles"]
            or not prof_json["data"]["games"]
        ):
            raise AssertionError(f"GET /api/profiles failed: {resp.status} {prof_json!r}")

    async with session.get(f"{base_url}/api/mods/catalog") as resp:
        mods_json = await resp.json()
        if resp.status != 200 or not mods_json["data"]["mods"]:
            raise AssertionError(f"GET /api/mods/catalog failed: {resp.status}")

    for extra_api in ("/api/games/scan", "/api/buyers-guide"):
        async with session.get(f"{base_url}{extra_api}") as resp:
            payload = await resp.json()
            if resp.status != 200 or not payload.get("ok"):
                raise AssertionError(f"GET {extra_api} failed: {resp.status}")
    return csrf_token


async def _await_ws_pong(
    ws: aiohttp.ClientWebSocketResponse, timeout_s: float = 5.0
) -> None:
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
            raise AssertionError(f"WebSocket closed before 'pong': {msg!r}")
    raise AssertionError(
        f"Timed out waiting for WebSocket 'pong' within {timeout_s:.1f}s "
        f"(drained {drained} frames)"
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
            raise AssertionError(
                f"Authenticated POST /api/output failed: {auth_resp.status} {auth_json!r}"
            )

    ws_url = base_url.replace("http://", "ws://", 1) + "/ws"
    async with session.ws_connect(ws_url, headers={"Origin": base_url}) as ws:
        frame = await ws.receive_json(timeout=5.0)
        if frame.get("type") != "telemetry" or not frame.get("data", {}).get("is_mock"):
            raise AssertionError(f"Unexpected WebSocket telemetry frame: {frame!r}")
        await ws.send_str("ping")
        await _await_ws_pong(ws, timeout_s=5.0)


async def _verify_live_http_and_ws(base_url: str) -> None:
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


def _terminate_process(proc: subprocess.Popen[str]) -> None:
    if proc.poll() is not None:
        return
    if sys.platform == "win32":
        with contextlib.suppress(OSError):
            proc.send_signal(signal.CTRL_BREAK_EVENT)
        try:
            proc.wait(timeout=6.0)
            return
        except subprocess.TimeoutExpired:
            taskkill = str(
                pathlib.Path(os.environ.get("SYSTEMROOT", r"C:\Windows"))
                / "System32"
                / "taskkill.exe"
            )
            subprocess.run(  # noqa: S603
                [taskkill, "/PID", str(proc.pid), "/T", "/F"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
                timeout=10,
            )
            proc.wait(timeout=5.0)
            return
    proc.terminate()
    try:
        proc.wait(timeout=8.0)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5.0)


async def _verify_zero_arg_ready(base_url: str) -> None:
    timeout = aiohttp.ClientTimeout(total=10.0)
    async with aiohttp.ClientSession(timeout=timeout) as session:
        async with session.get(f"{base_url}/") as idx_resp:
            if idx_resp.status != 200 or not await idx_resp.text():
                raise AssertionError(f"Zero-arg GET / failed: status={idx_resp.status}")
        async with session.get(f"{base_url}/api/state") as state_resp:
            payload = await state_resp.json()
            if state_resp.status != 200 or not payload.get("ok"):
                raise AssertionError(
                    f"Zero-arg GET /api/state failed: {state_resp.status} {payload!r}"
                )


def _verify_zero_arg_frozen_launch(exe_path: pathlib.Path, env: dict[str, str]) -> None:
    """Verify frozen double-click (zero-arg) default to `serve` and clean error when port busy."""
    blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    we_bound_8765 = False
    try:
        try:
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
                f"out={res_busy.stdout!r}, err={res_busy.stderr!r}"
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


def run_smoke_tests(exe_path: pathlib.Path) -> None:
    """Execute full CLI, HTTP, CSRF, bundled-asset, and WebSocket smoke suite on built .exe."""
    if not exe_path.is_file():
        raise FileNotFoundError(f"Executable not found for smoke test: {exe_path}")
    expected_version = _read_expected_version()
    with tempfile.TemporaryDirectory(prefix="dualsense_exe_smoke_") as tmp_dir:
        env = _isolated_smoke_env(pathlib.Path(tmp_dir))
        print(f"[smoke] Testing CLI subcommands on {exe_path}...", flush=True)
        _verify_cli_subcommands(exe_path, env, expected_version)

        print(
            "[smoke] Starting live serve --mock --port 0 --udp-port 0 --no-browser...",
            flush=True,
        )
        proc = _spawn_server_process(
            [str(exe_path), "serve", "--mock", "--port", "0", "--udp-port", "0", "--no-browser"],
            env,
        )
        try:
            base_url, _lines = _wait_for_server_url(proc, timeout_s=30.0)
            print(f"[smoke] Server listening at {base_url}; verifying HTTP/CSRF/WS...", flush=True)
            asyncio.run(_verify_live_http_and_ws(base_url))
        finally:
            _terminate_process(proc)
        _verify_zero_arg_frozen_launch(exe_path, env)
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
    parser.add_argument(
        "--skip-smoke",
        action="store_true",
        help="Skip live executable smoke tests after building",
    )
    parser.add_argument(
        "--smoke-only",
        action="store_true",
        help="Skip building and run live smoke tests against existing dist binary",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    exe_path = DIST_ONEDIR if args.onedir else DIST_ONEFILE
    if not args.smoke_only:
        exe_path = build_executable(onedir=bool(args.onedir))
    if not args.skip_smoke:
        run_smoke_tests(exe_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
