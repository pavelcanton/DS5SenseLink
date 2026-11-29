"""Command-line interface for DualSense Bridge (Layer 4, zero-install stdlib top-level)."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import ipaddress
import json
import multiprocessing
import os
import re
import sys
import webbrowser
from collections.abc import Awaitable, Callable, Sequence
from typing import TYPE_CHECKING, Any

from dualsense_bridge import __version__
from dualsense_bridge.audio.playback import enumerate_winmm_audio_devices
from dualsense_bridge.audio.wasapi_com import (
    WasapiEndpointDescriptor,
    enumerate_wasapi_render_endpoints,
)
from dualsense_bridge.doctor._scrub import scrub_diag_value, scrub_pii_text
from dualsense_bridge.doctor.checks import RUDESKTOP_DEFAULT_PORT, run_diagnostics
from dualsense_bridge.paths import is_frozen
from dualsense_bridge.protocol._validation import mask_mac_address, strip_control_chars
from dualsense_bridge.protocol.triggers import TRIGGER_PRESETS
from dualsense_bridge.transport import (
    ConnectionMode,
    enumerate_dualsense_hid_devices,
    open_transport,
)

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

    _TrayBundle = tuple[
        WindowsTrayController | None, asyncio.Task[None] | None, set[asyncio.Task[None]]
    ]

_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})
_DEFAULT_DSX_UDP_PORT = 6969
_ENV_NO_BROWSER, _ENV_NO_PAUSE, _ENV_MOCK = (
    "DUALSENSE_NO_BROWSER", "DUALSENSE_NO_PAUSE", "DUALSENSE_MOCK",
)
_TRUTHY_ENV_VALUES: frozenset[str] = frozenset({"1", "true", "yes", "on"})
_WASAPI_VID_PID_RE = re.compile(r"VID_[0-9A-Fa-f]{4}&PID_[0-9A-Fa-f]{4}", re.IGNORECASE)


class _HostValidationError(ValueError): ...


class _PortValidationError(ValueError): ...


class _ServeStartupError(RuntimeError): ...


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in _TRUTHY_ENV_VALUES


def _safe_print(text: str, *, file: Any = None, flush: bool = False) -> None:
    stream = sys.stdout if file is None else file
    try:
        print(text, file=stream, flush=flush)
    except UnicodeEncodeError:
        enc = getattr(stream, "encoding", None) or "ascii"
        safe = text.encode(enc, errors="replace").decode(enc, errors="replace")
        print(safe, file=stream, flush=flush)


def _err(text: str) -> None:
    _safe_print(text, file=sys.stderr, flush=True)


def _format_http_url(host: str, port: int) -> str:
    host_url = f"[{host}]" if ":" in host and not host.startswith("[") else host
    return f"http://{host_url}:{port}"


def _suggest_alt_port(port: int) -> int:
    if 1 <= port < 65535:
        alt = port + 1
        return alt + 1 if alt == RUDESKTOP_DEFAULT_PORT else alt
    return 8766


def _validate_port(flag: str, label: str, value: Any, zero_desc: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or not (0 <= value <= 65535):
        raise _PortValidationError(
            f"Invalid {flag} {value}: use 0 ({zero_desc}) or 1..65535 (not 3240)."
        )
    if value == RUDESKTOP_DEFAULT_PORT:
        raise _PortValidationError(f"{label} 3240 is reserved for local USB/IP (e.g. RuDesktop).")


def _validate_serve_endpoint(host: str, port: int, udp_port: int, dsu_port: int = 0) -> None:
    if host not in _LOOPBACK_HOSTS:
        raise _HostValidationError(
            f"Web UI must bind to a loopback host ({sorted(_LOOPBACK_HOSTS)}), got {host!r}"
        )
    _validate_port("--port", "Port", port, "ephemeral")
    _validate_port("--udp-port", "UDP port", udp_port, "disabled")
    _validate_port("--dsu-port", "DSU port", dsu_port, "disabled")
    if udp_port > 0 and dsu_port > 0 and udp_port == dsu_port:
        raise _PortValidationError(f"--udp-port and --dsu-port cannot both use port {udp_port}.")


def _maybe_pause_before_exit() -> None:
    stdin = sys.stdin
    if _env_flag(_ENV_NO_PAUSE) or stdin is None or not getattr(stdin, "isatty", lambda: False)():
        return
    _err("\nPress Enter to close this window...")
    with contextlib.suppress(EOFError, OSError, KeyboardInterrupt):
        input()


def _resolve_bound_port(site: web.TCPSite, requested_port: int) -> int:
    """Return actual OS-assigned TCP port after TCPSite.start() (resolves --port 0)."""
    if requested_port != 0:
        return requested_port
    sockets = getattr(getattr(site, "_server", None), "sockets", None) or ()
    if sockets:
        sn: object = sockets[0].getsockname()
        if isinstance(sn, tuple) and len(sn) >= 2 and isinstance(sn[1], int):
            return sn[1]
    return requested_port


def _verify_bound_sockets(site: web.TCPSite, requested_port: int) -> int:
    """Verify every bound socket is loopback-only and never lands on reserved port 3240."""
    for sock in getattr(getattr(site, "_server", None), "sockets", None) or ():
        sn: object = sock.getsockname()
        if not isinstance(sn, tuple) or len(sn) < 2:
            continue
        raw_ip = str(sn[0]).split("%", 1)[0]
        try:
            addr = ipaddress.ip_address(raw_ip)
        except ValueError as exc:
            raise _HostValidationError(f"Unparseable bound socket host: {raw_ip!r}") from exc
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        if not addr.is_loopback:
            raise _HostValidationError(f"Refusing non-loopback bound address {raw_ip!r}.")
        if isinstance(sn[1], int) and sn[1] == RUDESKTOP_DEFAULT_PORT:
            raise _PortValidationError(f"Bound TCP port {RUDESKTOP_DEFAULT_PORT} is reserved.")
    return _resolve_bound_port(site, requested_port)


def _resolve_cli_argv(argv: Sequence[str] | None) -> tuple[Sequence[str] | None, bool]:
    """Default zero-arg frozen executable launches (double-click) to `serve`."""
    if argv is None and is_frozen() and len(sys.argv) <= 1:
        return ["serve"], True
    return argv, False


def _print_missing_dependency(exc: ModuleNotFoundError) -> int:
    pkg = scrub_pii_text(exc.name or "required dependency")
    _err(
        f"ERROR: Missing runtime dependency '{pkg}'.\nRun: py -m pip install -e .\n"
        "(Note: 'doctor' and 'probe-hid' work zero-install using Python stdlib only.)"
    )
    return 1


def _build_engine(
    transport: ControllerTransport, *, explicit_mock: bool
) -> DualSenseWorkbenchEngine:
    from dualsense_bridge.core.engine import DualSenseWorkbenchEngine

    return DualSenseWorkbenchEngine(transport, explicit_mock=explicit_mock)


def _cmd_doctor(as_json: bool) -> int:
    try:
        report = run_diagnostics()
    except Exception as exc:
        err = scrub_pii_text(str(exc))
        if as_json:
            doc = {"error": err, "has_errors": True, "error_count": 1, "warning_count": 0}
            print(json.dumps({**doc, "items": []}, indent=2, ensure_ascii=True))
        else:
            _err(f"ERROR: Doctor failed: {err}")
        return 1
    if as_json:
        print(json.dumps(report.to_dict(), indent=2, ensure_ascii=True))
        return 1 if report.has_errors else 0
    _safe_print(
        f"DualSense Bridge Doctor | Windows Build {report.os_build} | "
        f"Recommended USB/IP port: {report.recommended_usbip_port}\n{'-' * 78}"
    )
    for item in report.items:
        _safe_print(
            f"[{item.level.upper().ljust(5)}] {scrub_pii_text(item.title)} ({item.code})\n"
            f"        {scrub_pii_text(item.summary)}"
        )
        if item.recommendation:
            _safe_print(f"        -> {scrub_pii_text(item.recommendation)}")
    _safe_print(f"{'-' * 78}\nWarnings: {report.warning_count} | Errors: {report.error_count}")
    return 1 if report.has_errors else 0


def _clean_cli_text(text: str) -> str:
    return scrub_pii_text(strip_control_chars(scrub_pii_text(text)))


def _public_device_dict(dev: object) -> dict[str, Any]:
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


def _format_safe_wasapi_instance(instance_id: str) -> str:
    match = _WASAPI_VID_PID_RE.search(strip_control_chars(instance_id))
    return match.group(0).upper() if match else "<redacted>"


def _format_device_extras(dev: object) -> str:
    pub = _public_device_dict(dev)
    fields = (
        ("MAC", "mac_address"), ("FW", "firmware_version"), ("update", "update_version"),
        ("HW", "hardware_info"), ("build", "build_date"),
    )
    parts: list[str] = []
    for lbl, key in fields:
        val = _clean_cli_text(str(pub.get(key) or ""))
        if val:
            parts.append(f"{lbl}={val}")
    return ", ".join(parts)


def _print_probe_audio() -> None:
    try:
        wasapi_render: list[WasapiEndpointDescriptor] | None = enumerate_wasapi_render_endpoints()
    except (OSError, RuntimeError) as exc:
        msg = scrub_pii_text(str(exc))
        _err(f"WARNING: WASAPI render unavailable ({msg}); falling back to winmm.")
        wasapi_render = None
    if wasapi_render is not None:
        ds_w = [ep for ep in wasapi_render if ep.is_dualsense]
        _safe_print(
            f"DualSense WASAPI Render endpoints (VID/PID verified): {len(ds_w)} "
            f"(total render: {len(wasapi_render)})"
        )
        for ep in ds_w:
            safe_name = _clean_cli_text(ep.friendly_name or "Unnamed WASAPI Endpoint")
            safe_inst = _format_safe_wasapi_instance(ep.instance_id)
            _safe_print(f"  - [wasapi-render] {safe_name} (instance={safe_inst})")
    try:
        audio = enumerate_winmm_audio_devices()
    except OSError as exc:
        _err(f"WARNING: winmm audio enumeration unavailable ({scrub_pii_text(str(exc))}).")
        audio = []
    ds_a = [aep for aep in audio if aep.is_dualsense]
    _safe_print(f"DualSense Audio endpoints found: {len(ds_a)} (total system audio: {len(audio)})")
    for aep in ds_a:
        safe_name = _clean_cli_text(aep.name)
        _safe_print(f"  - [{aep.direction}] #{aep.device_id}: {safe_name} ({aep.channels} ch)")


def _cmd_probe_hid() -> int:
    try:
        devices = enumerate_dualsense_hid_devices()
    except OSError as exc:
        _err(f"ERROR: DualSense HID probe failed: {scrub_pii_text(str(exc))}")
        return 1
    _safe_print(f"DualSense HID devices found: {len(devices)}")
    for d in devices:
        pub = _public_device_dict(d)
        safe_name = _clean_cli_text(str(pub.get("product_name") or "DualSense"))
        safe_mode = _clean_cli_text(str(pub.get("connection_mode") or "unknown"))
        safe_serial = _clean_cli_text(str(pub.get("serial") or "")) or "n/a"
        vid = int(pub.get("vid", 0))
        pid = int(pub.get("pid", 0))
        _safe_print(
            f"  - {safe_name} (VID=0x{vid:04X}, PID=0x{pid:04X}, "
            f"mode={safe_mode}, serial={safe_serial})"
        )
        if extras := _format_device_extras(d):
            _safe_print(f"    details: {extras}")
    _print_probe_audio()
    return 0


def _cmd_trigger_test(preset_name: str, side: str, prefer_mock: bool) -> int:
    if preset_name not in TRIGGER_PRESETS:
        valid = ", ".join(sorted(TRIGGER_PRESETS))
        _err(f"Unknown preset '{scrub_pii_text(preset_name)}'. Valid presets: {valid}")
        return 2
    effect, transport = TRIGGER_PRESETS[preset_name], None
    try:
        transport = open_transport(prefer_mock=prefer_mock)
        engine = _build_engine(transport, explicit_mock=prefer_mock)
        wire = engine.apply_trigger(
            "left" if side == "left" else "right", effect, source="MANUAL_LAB"
        )
        pub = _public_device_dict(transport.device_info)
        safe_prod = _clean_cli_text(str(pub.get("product_name") or "DualSense"))
        safe_mode = _clean_cli_text(str(pub.get("connection_mode") or "unknown"))
        _safe_print(
            f"Device:   {safe_prod} ({safe_mode})\n"
            f"Preset:   {preset_name} ({effect.mode}) -> {side.upper()}\n"
            f"Curve:    {effect.sample_force_curve()}\nWire HEX: {wire.hex()} ({len(wire)} bytes)"
        )
        return 0
    except ModuleNotFoundError as exc:
        return _print_missing_dependency(exc)
    except Exception as exc:
        _err(f"ERROR: Trigger test failed: {scrub_pii_text(str(exc))}")
        return 1
    finally:
        if transport is not None:
            with contextlib.suppress(Exception):
                transport.close()


async def _start_dsx_udp(engine: DualSenseWorkbenchEngine, udp_port: int) -> DsxUdpServer | None:
    if udp_port <= 0:
        return None
    from dualsense_bridge.mods.dsx_udp import DsxUdpServer

    dsx = DsxUdpServer(engine, host="127.0.0.1", port=udp_port)
    try:
        bound_udp = await dsx.start()
    except OSError as exc:
        _err(f"WARNING: Could not bind DSX UDP port {udp_port}: {scrub_pii_text(str(exc))}")
        return None
    print(f"DSX Legacy UDP Server listening on udp://127.0.0.1:{bound_udp}", flush=True)
    return dsx


def _announce_server_ready(
    host: str, bound_port: int, product_name: str, *, open_browser: bool
) -> str:
    url = _format_http_url(host, bound_port)
    safe_prod = _clean_cli_text(product_name)
    _safe_print(
        f"DualSense Bridge Workbench running at {url} ({safe_prod})\nPress Ctrl+C to stop.",
        flush=True,
    )
    if open_browser and bound_port > 0:
        try:
            webbrowser.open(url)
        except (OSError, webbrowser.Error) as exc:
            _err(f"WARNING: Could not open browser automatically: {scrub_pii_text(str(exc))}")
    return url


async def _start_dsu_udp(engine: DualSenseWorkbenchEngine, dsu_port: int) -> bool:
    if dsu_port <= 0:
        return False
    try:
        status = await engine.start_dsu(host="127.0.0.1", port=dsu_port)
    except (OSError, ValueError) as exc:
        _err(f"WARNING: Could not bind DSU UDP port {dsu_port}: {scrub_pii_text(str(exc))}")
        return False
    print(f"DSU Motion UDP Server listening on udp://127.0.0.1:{status['port']}", flush=True)
    return True


def _build_tray_state(engine: DualSenseWorkbenchEngine) -> TrayState:
    from dualsense_bridge.core.win32_tray import TrayState

    snap = engine.get_snapshot()
    arb, inp = snap["arbitration"], snap["input"]
    return TrayState(
        connection_mode=arb["connection_mode"], connected=bool(snap["connected"]),
        battery_percent=int(inp["battery_percent"]), battery_status=inp["battery_status"],
        active_label=str(arb.get("label") or "Default"),
        live_haptics_running=bool(snap["audio"]["live_haptics"]["running"]),
        eco_active=bool(snap.get("power_guardian", {}).get("eco_active", False)),
    )


async def _tray_refresh_loop(
    tray: WindowsTrayController, engine: DualSenseWorkbenchEngine, shutdown_event: asyncio.Event
) -> None:
    while not shutdown_event.is_set() and tray.is_running:
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(shutdown_event.wait(), timeout=1.0)
        if shutdown_event.is_set() or not tray.is_running:
            break
        with contextlib.suppress(Exception):
            tray.update_state(_build_tray_state(engine))


def _make_tray_callbacks(
    engine: DualSenseWorkbenchEngine, url: str, shutdown_event: asyncio.Event,
    loop: asyncio.AbstractEventLoop, bg_tasks: set[asyncio.Task[None]],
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
        (
            engine.stop_live_haptics()
            if engine.get_live_haptics_status().running
            else engine.start_live_haptics("auto")
        )

    def _toggle_eco() -> None:
        cur = bool(engine.get_power_guardian_status()["config"]["auto_eco_throttle_enabled"])
        engine.update_power_guardian_config({"auto_eco_throttle_enabled": not cur})

    def _quit() -> None:
        with contextlib.suppress(RuntimeError):
            loop.call_soon_threadsafe(shutdown_event.set)

    return TrayCallbacks(
        on_open_ui=lambda: _run_bg(lambda: webbrowser.open(url)),
        on_toggle_live_haptics=lambda: _run_bg(_toggle_live),
        on_toggle_eco=lambda: _run_bg(_toggle_eco),
        on_disconnect_bt=lambda: _run_bg(engine.disconnect_bluetooth), on_quit=_quit,
    )


async def _cleanup_aborted_tray_start(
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


async def _start_tray_controller(
    engine: DualSenseWorkbenchEngine, url: str, shutdown_event: asyncio.Event,
    loop: asyncio.AbstractEventLoop, *, backend: TrayBackend | None = None,
) -> _TrayBundle:
    from dualsense_bridge.core.win32_tray import WindowsTrayController

    bg_tasks: set[asyncio.Task[None]] = set()
    callbacks = _make_tray_callbacks(engine, url, shutdown_event, loop, bg_tasks)
    tray = WindowsTrayController(
        callbacks=callbacks, initial_state=_build_tray_state(engine), backend=backend
    )
    start_fut: asyncio.Future[bool] = loop.run_in_executor(None, tray.start)
    try:
        started = await asyncio.shield(start_fut)
    except BaseException:
        await _cleanup_aborted_tray_start(tray, start_fut)
        raise
    if not started:
        err = scrub_pii_text(tray.last_error or "unavailable")
        _err(f"WARNING: System tray icon could not start ({err}).")
        return None, None, bg_tasks
    return tray, asyncio.create_task(_tray_refresh_loop(tray, engine, shutdown_event)), bg_tasks


async def _cancel_tasks_deferred(
    tasks: Sequence[asyncio.Task[Any]], cancelled: asyncio.CancelledError | None
) -> asyncio.CancelledError | None:
    cur = asyncio.current_task()
    for task in tasks:
        if task.done():
            if not task.cancelled() and (exc := task.exception()) is not None:
                _err(f"WARNING: Background task failed: {scrub_pii_text(str(exc))}")
            continue
        task.cancel()
        try:
            await task
        except asyncio.CancelledError as exc:
            outer = cur is not None and cur.cancelling() > 0
            if (not task.cancelled() or outer) and cancelled is None:
                cancelled = exc
        except Exception as exc:
            _err(f"WARNING: Background task failed: {scrub_pii_text(str(exc))}")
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
        _err(f"WARNING: {label} failed: {scrub_pii_text(str(exc))}")
        return False, cancelled


async def _teardown_serve(
    runner: web.AppRunner | None, dsx: DsxUdpServer | None,
    engine: DualSenseWorkbenchEngine | None, transport: ControllerTransport | None,
    *, tray_task: asyncio.Task[None] | None = None, tray: WindowsTrayController | None = None,
    tray_bg_tasks: set[asyncio.Task[None]] | None = None,
) -> None:
    pending: list[asyncio.Task[Any]] = [t for t in (tray_task,) if t is not None]
    if tray_bg_tasks:
        pending.extend(list(tray_bg_tasks))
    cancelled = await _cancel_tasks_deferred(pending, None)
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


async def _run_serve(
    *, host: str, port: int, udp_port: int, prefer_mock: bool, wire_mode: ConnectionMode,
    open_browser: bool, dsu_port: int = 0, enable_tray: bool = False,
    tray_backend: TrayBackend | None = None,
) -> None:
    _validate_serve_endpoint(host, port, udp_port, dsu_port)
    from aiohttp import web

    from dualsense_bridge.web.server import create_web_app

    transport: ControllerTransport | None = None
    engine: DualSenseWorkbenchEngine | None = None
    dsx: DsxUdpServer | None = None
    runner: web.AppRunner | None = None
    tray_bundle: _TrayBundle = (None, None, set())
    shutdown_event = asyncio.Event()
    try:
        try:
            transport = open_transport(prefer_mock=prefer_mock, mock_wire_mode=wire_mode)
            engine = _build_engine(transport, explicit_mock=prefer_mock)
            await engine.start(poll_hz=25.0)
            dsx = await _start_dsx_udp(engine, udp_port)
            await _start_dsu_udp(engine, dsu_port)
            runner = web.AppRunner(create_web_app(engine, dsx))
            await runner.setup()
        except OSError as exc:
            raise _ServeStartupError(scrub_pii_text(str(exc))) from exc
        site = web.TCPSite(runner, host=host, port=port)
        await site.start()
        try:
            bound = _verify_bound_sockets(site, port)
            pub = _public_device_dict(transport.device_info)
            prod = _clean_cli_text(str(pub.get("product_name") or "DualSense"))
            url = _announce_server_ready(host, bound, prod, open_browser=open_browser)
            if enable_tray:
                tray_bundle = await _start_tray_controller(
                    engine, url, shutdown_event, asyncio.get_running_loop(), backend=tray_backend
                )
        except OSError as exc:
            raise _ServeStartupError(scrub_pii_text(str(exc))) from exc
        await shutdown_event.wait()
    except (KeyboardInterrupt, asyncio.CancelledError):
        pass
    finally:
        shutdown_event.set()
        tray, tray_task, tray_bg = tray_bundle
        await _teardown_serve(
            runner, dsx, engine, transport, tray_task=tray_task, tray=tray, tray_bg_tasks=tray_bg
        )


def _add_serve_subparser(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    p = sub.add_parser("serve", help="Start local Web UI Dashboard and DSX UDP 6969 server")
    p.add_argument("--host", default="127.0.0.1", help="Bind host (default 127.0.0.1)")
    p.add_argument("--port", type=int, default=8765, help="HTTP Web UI port (default 8765)")
    p.add_argument("--udp-port", type=int, default=_DEFAULT_DSX_UDP_PORT, help="DSX UDP (0=off)")
    p.add_argument("--mock", action="store_true", help="Force mock simulator transport")
    p.add_argument("--wire-mode", choices=("usb", "bluetooth"), default="usb", help="Wire mode")
    p.add_argument("--no-browser", action="store_true", help="Do not auto-open browser")
    p.add_argument("--tray", action="store_true", help="Enable Windows system tray icon and menu")
    p.add_argument("--minimized", action="store_true", help="Start minimized to tray")
    p.add_argument("--dsu-port", type=int, default=0, help="DSU motion UDP port (0=off)")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dualsense-bridge",
        description="MIT DualSense PC Software Adapter, Trigger Lab, Audio/Haptics & DSX Workbench",
    )
    parser.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    p_doc = sub.add_parser("doctor", help="Run read-only Windows environment diagnostics")
    p_doc.add_argument("--json", action="store_true", help="Output JSON report")
    sub.add_parser("probe-hid", help="List connected Sony DualSense HID and audio endpoints")
    p_trig = sub.add_parser("trigger-test", help="Encode and send a safe trigger preset")
    p_trig.add_argument("--preset", default="heavy_rifle", help="Preset name from TRIGGER_PRESETS")
    p_trig.add_argument("--side", choices=("left", "right"), default="right")
    p_trig.add_argument("--mock", action="store_true", help="Force mock simulator transport")
    _add_serve_subparser(sub)
    p_sync = sub.add_parser("sync-catalogs", help="Fetch latest validated catalogs from GitHub")
    p_sync.add_argument("--json", action="store_true", help="Output catalog sync status as JSON")
    return parser


def _cmd_sync_catalogs(as_json: bool) -> int:
    try:
        from dualsense_bridge.core.catalog_sync import CatalogManager

        status = asyncio.run(CatalogManager().sync_from_github())
    except ModuleNotFoundError as exc:
        return _print_missing_dependency(exc)
    except Exception as exc:
        _err(f"ERROR: Catalog sync failed: {scrub_pii_text(str(exc))}")
        return 1
    safe_status: dict[str, Any] = scrub_diag_value(status)
    if as_json:
        print(json.dumps(safe_status, indent=2, ensure_ascii=True))
    else:
        _safe_print(
            f"Catalogs synced: {safe_status['games_total']} games (+{safe_status['games_user']} "
            f"custom), {safe_status['mods_total']} mods (+{safe_status['mods_user']} custom)."
        )
    return 0


def _report_serve_error(exc: Exception, args: argparse.Namespace) -> int:
    if isinstance(exc, ModuleNotFoundError):
        return _print_missing_dependency(exc)
    msg = scrub_pii_text(str(exc))
    if isinstance(exc, _HostValidationError):
        _err(f"ERROR: {msg}\nHint: Use --host 127.0.0.1 (loopback only).")
        return 2
    if isinstance(exc, _PortValidationError):
        _err(f"ERROR: {msg}\nHint: Use port 0 or 1..65535 (not reserved USB/IP port 3240).")
        return 2
    if isinstance(exc, ValueError):
        _err(f"ERROR: {msg}")
        return 2
    if isinstance(exc, OSError):
        alt, url = _suggest_alt_port(args.port), _format_http_url(args.host, args.port)
        _err(
            f"ERROR: Could not bind Web UI on {url}: {msg}\n"
            f"Hint: Port {args.port} may already be in use. Retry with --port {alt}."
        )
        return 1
    _err(f"ERROR: DualSense Bridge failed to start: {msg}")
    return 1


def _run_serve_cli(args: argparse.Namespace, *, pause_on_error: bool = False) -> int:
    minimized = bool(getattr(args, "minimized", False))
    enable_tray = bool(getattr(args, "tray", False)) or minimized
    open_browser = not minimized and not bool(args.no_browser) and not _env_flag(_ENV_NO_BROWSER)
    prefer_mock = bool(args.mock) or _env_flag(_ENV_MOCK)
    dsu_port = getattr(args, "dsu_port", 0)
    exit_code = 0
    try:
        _validate_serve_endpoint(args.host, args.port, args.udp_port, dsu_port)
        asyncio.run(_run_serve(
            host=args.host, port=args.port, udp_port=args.udp_port, prefer_mock=prefer_mock,
            wire_mode=args.wire_mode, open_browser=open_browser, dsu_port=dsu_port,
            enable_tray=enable_tray,
        ))
    except KeyboardInterrupt:
        return 0
    except Exception as exc:
        exit_code = _report_serve_error(exc, args)
    if exit_code != 0 and pause_on_error:
        _maybe_pause_before_exit()
    return exit_code


def main(argv: Sequence[str] | None = None) -> int:
    if is_frozen():
        multiprocessing.freeze_support()
    effective_argv, double_clicked = _resolve_cli_argv(argv)
    args = build_parser().parse_args(effective_argv)
    if args.command == "serve":
        return _run_serve_cli(args, pause_on_error=double_clicked)
    try:
        if args.command == "doctor":
            return _cmd_doctor(as_json=bool(args.json))
        if args.command == "probe-hid":
            return _cmd_probe_hid()
        if args.command == "trigger-test":
            return _cmd_trigger_test(args.preset, args.side, prefer_mock=bool(args.mock))
        if args.command == "sync-catalogs":
            return _cmd_sync_catalogs(as_json=bool(args.json))
    except KeyboardInterrupt:
        _err("Interrupted.")
        return 130
    return 0
