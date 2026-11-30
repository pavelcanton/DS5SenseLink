"""Lazy runtime helpers for CLI formatting, tray lifecycle, and serve teardown (Layer 4)."""

from __future__ import annotations

import asyncio
import contextlib
import re
import sys
from collections.abc import Awaitable, Callable, Sequence
from typing import TYPE_CHECKING, Any

from dualsense_bridge.doctor._scrub import scrub_pii_text
from dualsense_bridge.protocol._validation import mask_mac_address, strip_control_chars

if TYPE_CHECKING:
    from aiohttp import web

    from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
    from dualsense_bridge.core.win32_tray import (
        TrayBackend,
        TrayCallbacks,
        TrayState,
        WindowsTrayController,
    )
    from dualsense_bridge.mods.dsx_udp import DsxUdpServer
    from dualsense_bridge.transport.base import ControllerTransport

    TrayBundle = tuple[
        WindowsTrayController | None, asyncio.Task[None] | None, set[asyncio.Task[None]]
    ]

_WASAPI_VID_PID_RE = re.compile(r"VID_[0-9A-Fa-f]{4}&PID_[0-9A-Fa-f]{4}", re.IGNORECASE)


def safe_print(text: str, *, file: Any = None, flush: bool = False) -> None:
    stream = sys.stdout if file is None else file
    try:
        print(text, file=stream, flush=flush)
    except UnicodeEncodeError:
        enc = getattr(stream, "encoding", None) or "ascii"
        safe = text.encode(enc, errors="replace").decode(enc, errors="replace")
        print(safe, file=stream, flush=flush)


def err(text: str) -> None:
    safe_print(text, file=sys.stderr, flush=True)


def clean_cli_text(text: str) -> str:
    return scrub_pii_text(strip_control_chars(scrub_pii_text(text)))


def public_device_dict(dev: object) -> dict[str, Any]:
    to_public = getattr(dev, "to_public_dict", None)
    if callable(to_public):
        raw = to_public()
        if isinstance(raw, dict):
            return raw
    raw_serial = str(getattr(dev, "serial", "") or "").strip()
    raw_mac = str(getattr(dev, "mac_address", "") or "")
    return {
        "vid": int(getattr(dev, "vid", 0)),
        "pid": int(getattr(dev, "pid", 0)),
        "product_name": strip_control_chars(str(getattr(dev, "product_name", "") or "")).strip(),
        "connection_mode": strip_control_chars(
            str(getattr(dev, "connection_mode", "") or "")
        ).strip(),
        "serial": "<redacted>" if raw_serial else "",
        "mac_address": mask_mac_address(raw_mac),
        "firmware_version": strip_control_chars(
            str(getattr(dev, "firmware_version", "") or "")
        ).strip(),
        "update_version": strip_control_chars(
            str(getattr(dev, "update_version", "") or "")
        ).strip(),
        "hardware_info": strip_control_chars(
            str(getattr(dev, "hardware_info", "") or "")
        ).strip(),
        "build_date": strip_control_chars(str(getattr(dev, "build_date", "") or "")).strip(),
    }


def format_safe_wasapi_instance(instance_id: str) -> str:
    match = _WASAPI_VID_PID_RE.search(strip_control_chars(instance_id))
    return match.group(0).upper() if match else "<redacted>"


def format_device_extras(dev: object) -> str:
    pub = public_device_dict(dev)
    fields = (
        ("MAC", "mac_address"),
        ("FW", "firmware_version"),
        ("update", "update_version"),
        ("HW", "hardware_info"),
        ("build", "build_date"),
    )
    parts: list[str] = []
    for lbl, key in fields:
        val = clean_cli_text(str(pub.get(key) or ""))
        if val:
            parts.append(f"{lbl}={val}")
    return ", ".join(parts)


def build_tray_state(engine: DualSenseWorkbenchEngine) -> TrayState:
    from dualsense_bridge.core.win32_tray import TrayState

    snap = engine.get_snapshot()
    arb, inp = snap["arbitration"], snap["input"]
    return TrayState(
        connection_mode=arb["connection_mode"],
        connected=bool(snap["connected"]),
        battery_percent=int(inp["battery_percent"]),
        battery_status=inp["battery_status"],
        active_label=str(arb.get("label") or "Default"),
        live_haptics_running=bool(snap["audio"]["live_haptics"]["running"]),
        eco_active=bool(snap.get("power_guardian", {}).get("eco_active", False)),
    )


async def tray_refresh_loop(
    tray: WindowsTrayController, engine: DualSenseWorkbenchEngine, shutdown_event: asyncio.Event
) -> None:
    while not shutdown_event.is_set() and tray.is_running:
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(shutdown_event.wait(), timeout=1.0)
        if shutdown_event.is_set() or not tray.is_running:
            break
        with contextlib.suppress(Exception):
            tray.update_state(build_tray_state(engine))


def make_tray_callbacks(
    engine: DualSenseWorkbenchEngine, url: str, shutdown_event: asyncio.Event,
    loop: asyncio.AbstractEventLoop, bg_tasks: set[asyncio.Task[None]], *,
    open_url: Callable[[str], Any],
) -> TrayCallbacks:
    from dualsense_bridge.core.win32_tray import TrayCallbacks

    def _run_bg(fn: Callable[[], Any]) -> None:
        if shutdown_event.is_set():
            return

        async def _worker() -> None:
            if not shutdown_event.is_set():
                with contextlib.suppress(Exception):
                    await asyncio.to_thread(fn)

        def _spawn() -> None:
            if not shutdown_event.is_set():
                task = loop.create_task(_worker())
                bg_tasks.add(task)
                task.add_done_callback(bg_tasks.discard)

        with contextlib.suppress(RuntimeError):
            loop.call_soon_threadsafe(_spawn)

    def _toggle_live() -> None:
        if engine.get_live_haptics_status().running:
            engine.stop_live_haptics()
        else:
            engine.start_live_haptics("auto")

    def _toggle_eco() -> None:
        cur = bool(engine.get_power_guardian_status()["config"]["auto_eco_throttle_enabled"])
        engine.update_power_guardian_config({"auto_eco_throttle_enabled": not cur})

    def _quit() -> None:
        with contextlib.suppress(RuntimeError):
            loop.call_soon_threadsafe(shutdown_event.set)

    return TrayCallbacks(
        on_open_ui=lambda: _run_bg(lambda: open_url(url)),
        on_toggle_live_haptics=lambda: _run_bg(_toggle_live),
        on_toggle_eco=lambda: _run_bg(_toggle_eco),
        on_disconnect_bt=lambda: _run_bg(engine.disconnect_bluetooth), on_quit=_quit,
    )


async def cleanup_aborted_tray_start(
    tray: WindowsTrayController, start_fut: asyncio.Future[bool]
) -> None:
    stopped = False

    def _stop_once(fut: asyncio.Future[bool]) -> None:
        nonlocal stopped
        if not stopped and not fut.cancelled() and fut.exception() is None and fut.result():
            stopped = True
            with contextlib.suppress(Exception):
                tray.stop()

    if not start_fut.done():
        start_fut.add_done_callback(_stop_once)
        with contextlib.suppress(BaseException):
            await asyncio.wait_for(asyncio.shield(start_fut), timeout=2.0)
    if start_fut.done():
        _stop_once(start_fut)


async def start_tray_controller(
    engine: DualSenseWorkbenchEngine,
    url: str,
    shutdown_event: asyncio.Event,
    loop: asyncio.AbstractEventLoop,
    *,
    open_url: Callable[[str], Any],
    backend: TrayBackend | None = None,
) -> TrayBundle:
    from dualsense_bridge.core.win32_tray import WindowsTrayController

    bg_tasks: set[asyncio.Task[None]] = set()
    callbacks = make_tray_callbacks(
        engine, url, shutdown_event, loop, bg_tasks, open_url=open_url
    )
    tray = WindowsTrayController(
        callbacks=callbacks, initial_state=build_tray_state(engine), backend=backend
    )
    start_fut: asyncio.Future[bool] = loop.run_in_executor(None, tray.start)
    try:
        started = await asyncio.shield(start_fut)
    except BaseException:
        await cleanup_aborted_tray_start(tray, start_fut)
        raise
    if not started:
        msg = scrub_pii_text(tray.last_error or "unavailable")
        err(f"WARNING: System tray icon could not start ({msg}).")
        return None, None, bg_tasks
    return tray, asyncio.create_task(tray_refresh_loop(tray, engine, shutdown_event)), bg_tasks


async def cancel_tasks_deferred(
    tasks: Sequence[asyncio.Task[Any]], cancelled: asyncio.CancelledError | None
) -> asyncio.CancelledError | None:
    cur = asyncio.current_task()
    for task in tasks:
        if task.done():
            if not task.cancelled() and (exc := task.exception()) is not None:
                err(f"WARNING: Background task failed: {scrub_pii_text(str(exc))}")
            continue
        task.cancel()
        try:
            await task
        except asyncio.CancelledError as exc:
            outer = cur is not None and cur.cancelling() > 0
            if (not task.cancelled() or outer) and cancelled is None:
                cancelled = exc
        except Exception as exc:
            err(f"WARNING: Background task failed: {scrub_pii_text(str(exc))}")
    return cancelled


async def _run_cleanup_step(
    label: str, step_fn: Callable[[], Awaitable[Any]], cancelled: asyncio.CancelledError | None
) -> tuple[bool, asyncio.CancelledError | None]:
    try:
        await step_fn()
        return True, cancelled
    except asyncio.CancelledError as exc:
        return False, exc if cancelled is None else cancelled
    except Exception as exc:
        err(f"WARNING: {label} failed: {scrub_pii_text(str(exc))}")
        return False, cancelled


async def teardown_serve(
    runner: web.AppRunner | None,
    dsx: DsxUdpServer | None,
    engine: DualSenseWorkbenchEngine | None,
    transport: ControllerTransport | None,
    *,
    tray_task: asyncio.Task[None] | None = None,
    tray: WindowsTrayController | None = None,
    tray_bg_tasks: set[asyncio.Task[None]] | None = None,
) -> None:
    pending: list[asyncio.Task[Any]] = [t for t in (tray_task,) if t is not None]
    if tray_bg_tasks:
        pending.extend(list(tray_bg_tasks))
    cancelled = await cancel_tasks_deferred(pending, None)
    steps: list[tuple[str, Callable[[], Awaitable[Any]]]] = []
    if tray is not None:
        tray_ref = tray
        steps.append(("Tray shutdown", lambda: asyncio.to_thread(tray_ref.stop)))
    if runner is not None:
        steps.append(("Web runner cleanup", runner.cleanup))
    if dsx is not None:
        steps.append(("DSX UDP shutdown", dsx.stop))
    for label, step_fn in steps:
        _, cancelled = await _run_cleanup_step(label, step_fn, cancelled)
    engine_ok = False
    if engine is not None:
        engine_ok, cancelled = await _run_cleanup_step("Engine shutdown", engine.stop, cancelled)
    if not engine_ok and transport is not None:
        with contextlib.suppress(Exception):
            transport.close()
    if cancelled is not None:
        raise cancelled
