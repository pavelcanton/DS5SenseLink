"""Command-line interface for DualSense Bridge (Layer 4, zero-install stdlib top-level)."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import os
import sys
import webbrowser
from collections.abc import Sequence
from typing import TYPE_CHECKING, Any

from dualsense_bridge import __version__
from dualsense_bridge.audio.playback import enumerate_winmm_audio_devices
from dualsense_bridge.audio.wasapi_com import (
    WasapiEndpointDescriptor,
    enumerate_wasapi_render_endpoints,
)
from dualsense_bridge.doctor.checks import (
    RUDESKTOP_DEFAULT_PORT,
    _scrub_pii_text,
    run_diagnostics,
)
from dualsense_bridge.paths import is_frozen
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

_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})
_DEFAULT_DSX_UDP_PORT = 6969
_ENV_NO_BROWSER = "DUALSENSE_NO_BROWSER"
_ENV_NO_PAUSE = "DUALSENSE_NO_PAUSE"
_ENV_MOCK = "DUALSENSE_MOCK"
_TRUTHY_ENV_VALUES: frozenset[str] = frozenset({"1", "true", "yes", "on"})


class _HostValidationError(ValueError):
    """Raised when --host is not an allowed loopback address."""


class _PortValidationError(ValueError):
    """Raised when --port or --udp-port is out of bounds or targets reserved port 3240."""


class _ServeStartupError(RuntimeError):
    """Raised when non-bind OSError occurs during serve startup before site.start()."""


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in _TRUTHY_ENV_VALUES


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
            f"Invalid {flag} {value}: must be 0 ({zero_desc}) or 1..65535 "
            f"(excluding reserved port {RUDESKTOP_DEFAULT_PORT})."
        )
    if value == RUDESKTOP_DEFAULT_PORT:
        raise _PortValidationError(
            f"{label} {RUDESKTOP_DEFAULT_PORT} is reserved for local USB/IP services "
            "(e.g. RuDesktop) and cannot be used by DualSense Bridge."
        )


def _validate_serve_endpoint(host: str, port: int, udp_port: int, dsu_port: int = 0) -> None:
    if host not in _LOOPBACK_HOSTS:
        raise _HostValidationError(
            f"DualSense Bridge Web UI must bind to a loopback host ({sorted(_LOOPBACK_HOSTS)}), "
            f"got {host!r}"
        )
    _validate_port("--port", "Port", port, "ephemeral")
    _validate_port("--udp-port", "UDP port", udp_port, "disabled")
    _validate_port("--dsu-port", "DSU port", dsu_port, "disabled")


def _should_pause_on_error() -> bool:
    if _env_flag(_ENV_NO_PAUSE):
        return False
    stdin = sys.stdin
    return stdin is not None and hasattr(stdin, "isatty") and bool(stdin.isatty())


def _maybe_pause_before_exit() -> None:
    if not _should_pause_on_error():
        return
    print("\nPress Enter to close this window...", file=sys.stderr, flush=True)
    with contextlib.suppress(EOFError, OSError, KeyboardInterrupt):
        input()


def _resolve_bound_port(site: web.TCPSite, requested_port: int) -> int:
    """Return actual OS-assigned TCP port after TCPSite.start() (resolves --port 0)."""
    if requested_port != 0:
        return requested_port
    server = getattr(site, "_server", None)
    sockets = getattr(server, "sockets", None) or ()
    if sockets:
        sockname: object = sockets[0].getsockname()
        if isinstance(sockname, tuple) and len(sockname) >= 2 and isinstance(sockname[1], int):
            return sockname[1]
    return requested_port


def _resolve_cli_argv(argv: Sequence[str] | None) -> tuple[Sequence[str] | None, bool]:
    """Default zero-arg frozen executable launches (double-click) to `serve`."""
    if argv is None and is_frozen() and len(sys.argv) <= 1:
        return ["serve"], True
    return argv, False


def _print_missing_dependency(exc: ModuleNotFoundError) -> int:
    pkg = _scrub_pii_text(exc.name or "required dependency")
    print(
        f"ERROR: Missing runtime dependency '{pkg}'.\n"
        "Run: py -m pip install -e .\n"
        "(Note: 'doctor' and 'probe-hid' work zero-install using Python stdlib only.)",
        file=sys.stderr,
        flush=True,
    )
    return 1


def _build_engine(
    transport: ControllerTransport, *, explicit_mock: bool
) -> DualSenseWorkbenchEngine:
    from dualsense_bridge.core.engine import DualSenseWorkbenchEngine

    return DualSenseWorkbenchEngine(transport, explicit_mock=explicit_mock)


def _cmd_doctor(as_json: bool) -> int:
    report = run_diagnostics()
    if as_json:
        print(json.dumps(report.to_dict(), indent=2, ensure_ascii=True))
        return 1 if report.has_errors else 0

    print(
        f"DualSense Bridge Doctor | Windows Build {report.os_build} | "
        f"Recommended USB/IP port: {report.recommended_usbip_port}"
    )
    print("-" * 78)
    for item in report.items:
        badge = item.level.upper().ljust(5)
        print(f"[{badge}] {_scrub_pii_text(item.title)} ({item.code})")
        print(f"        {_scrub_pii_text(item.summary)}")
        if item.recommendation:
            print(f"        -> {_scrub_pii_text(item.recommendation)}")
    print("-" * 78)
    print(f"Warnings: {report.warning_count} | Errors: {report.error_count}")
    return 1 if report.has_errors else 0


def _format_device_extras(dev: object) -> str:
    fields = (
        ("MAC", "mac_address"),
        ("FW", "firmware_version"),
        ("update", "update_version"),
        ("HW", "hardware_info"),
        ("build", "build_date"),
    )
    parts: list[str] = []
    for label, attr in fields:
        val = getattr(dev, attr, "")
        if val:
            parts.append(f"{label}={val}")
    return ", ".join(parts)


def _print_probe_audio() -> None:
    wasapi_render: list[WasapiEndpointDescriptor] = []
    wasapi_ok = False
    try:
        wasapi_render, wasapi_ok = enumerate_wasapi_render_endpoints(), True
    except (OSError, RuntimeError) as exc:
        print(
            f"WARNING: WASAPI render enumeration unavailable ({_scrub_pii_text(str(exc))}); "
            "falling back to winmm.",
            file=sys.stderr,
        )
    if wasapi_ok:
        ds_wasapi = [ep for ep in wasapi_render if ep.is_dualsense]
        print(
            f"DualSense WASAPI Render endpoints (VID/PID verified): {len(ds_wasapi)} "
            f"(total render: {len(wasapi_render)})"
        )
        for ep in ds_wasapi:
            print(f"  - [wasapi-render] {ep.friendly_name} (instance={ep.instance_id})")
    try:
        audio = enumerate_winmm_audio_devices()
    except OSError as exc:
        print(
            f"WARNING: winmm audio enumeration unavailable ({_scrub_pii_text(str(exc))}).",
            file=sys.stderr,
        )
        audio = []
    ds_audio = [audio_ep for audio_ep in audio if audio_ep.is_dualsense]
    print(f"DualSense Audio endpoints found: {len(ds_audio)} (total system audio: {len(audio)})")
    for audio_ep in ds_audio:
        print(
            f"  - [{audio_ep.direction}] #{audio_ep.device_id}: "
            f"{audio_ep.name} ({audio_ep.channels} ch)"
        )


def _cmd_probe_hid() -> int:
    try:
        devices = enumerate_dualsense_hid_devices()
    except OSError as exc:
        print(
            f"ERROR: DualSense HID probe failed: {_scrub_pii_text(str(exc))}",
            file=sys.stderr, flush=True,
        )
        return 1
    print(f"DualSense HID devices found: {len(devices)}")
    for d in devices:
        print(
            f"  - {d.product_name} (VID=0x{d.vid:04X}, PID=0x{d.pid:04X}, "
            f"mode={d.connection_mode}, serial={d.serial or 'n/a'})"
        )
        extras = _format_device_extras(d)
        if extras:
            print(f"    details: {extras}")
    _print_probe_audio()
    return 0


def _cmd_trigger_test(preset_name: str, side: str, prefer_mock: bool) -> int:
    if preset_name not in TRIGGER_PRESETS:
        valid = ", ".join(sorted(TRIGGER_PRESETS))
        safe = _scrub_pii_text(preset_name)
        print(f"Unknown preset '{safe}'. Valid presets: {valid}", file=sys.stderr)
        return 2
    effect = TRIGGER_PRESETS[preset_name]
    transport: ControllerTransport | None = None
    try:
        transport = open_transport(prefer_mock=prefer_mock)
        engine = _build_engine(transport, explicit_mock=prefer_mock)
        wire = engine.apply_trigger(
            "left" if side == "left" else "right", effect, source="MANUAL_LAB"
        )
        dev = transport.device_info
        print(f"Device:   {dev.product_name} ({dev.connection_mode})")
        print(f"Preset:   {preset_name} ({effect.mode}) -> {side.upper()}")
        print(f"Curve:    {effect.sample_force_curve()}")
        print(f"Wire HEX: {wire.hex()} ({len(wire)} bytes)")
        return 0
    except ModuleNotFoundError as exc:
        return _print_missing_dependency(exc)
    except Exception as exc:
        err = _scrub_pii_text(str(exc))
        print(f"ERROR: Trigger test failed: {err}", file=sys.stderr, flush=True)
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
        print(
            f"WARNING: Could not bind DSX UDP port {udp_port}: {_scrub_pii_text(str(exc))}",
            file=sys.stderr, flush=True,
        )
        return None
    print(f"DSX Legacy UDP Server listening on udp://127.0.0.1:{bound_udp}", flush=True)
    return dsx


def _announce_server_ready(
    host: str, bound_port: int, product_name: str, *, open_browser: bool
) -> str:
    url = _format_http_url(host, bound_port)
    print(f"DualSense Bridge Workbench running at {url} ({product_name})", flush=True)
    print("Press Ctrl+C to stop.", flush=True)
    if open_browser and bound_port > 0:
        try:
            webbrowser.open(url)
        except (OSError, webbrowser.Error) as exc:
            print(
                f"WARNING: Could not open browser automatically: {_scrub_pii_text(str(exc))}",
                file=sys.stderr, flush=True,
            )
    return url


async def _start_dsu_udp(engine: DualSenseWorkbenchEngine, dsu_port: int) -> bool:
    if dsu_port <= 0:
        return False
    try:
        status = await engine.start_dsu(host="127.0.0.1", port=dsu_port)
    except (OSError, ValueError) as exc:
        print(
            f"WARNING: Could not bind DSU UDP port {dsu_port}: {_scrub_pii_text(str(exc))}",
            file=sys.stderr, flush=True,
        )
        return False
    print(f"DSU Motion UDP Server listening on udp://127.0.0.1:{status['port']}", flush=True)
    return True


def _build_tray_state(engine: DualSenseWorkbenchEngine) -> TrayState:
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
    engine: DualSenseWorkbenchEngine,
    url: str,
    shutdown_event: asyncio.Event,
    loop: asyncio.AbstractEventLoop,
    bg_tasks: set[asyncio.Task[None]],
) -> TrayCallbacks:
    from dualsense_bridge.core.win32_tray import TrayCallbacks

    def _run_bg(fn: object) -> None:
        if not callable(fn) or shutdown_event.is_set():
            return

        async def _worker() -> None:
            if not shutdown_event.is_set():
                with contextlib.suppress(Exception):
                    await asyncio.to_thread(fn)

        def _spawn() -> None:
            if shutdown_event.is_set():
                return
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
        on_open_ui=lambda: _run_bg(lambda: webbrowser.open(url)),
        on_toggle_live_haptics=lambda: _run_bg(_toggle_live),
        on_toggle_eco=lambda: _run_bg(_toggle_eco),
        on_disconnect_bt=lambda: _run_bg(engine.disconnect_bluetooth),
        on_quit=_quit,
    )


async def _start_tray_controller(
    engine: DualSenseWorkbenchEngine, url: str, shutdown_event: asyncio.Event,
    loop: asyncio.AbstractEventLoop, *, backend: TrayBackend | None = None,
) -> tuple[WindowsTrayController | None, asyncio.Task[None] | None, set[asyncio.Task[None]]]:
    from dualsense_bridge.core.win32_tray import WindowsTrayController

    bg_tasks: set[asyncio.Task[None]] = set()
    callbacks = _make_tray_callbacks(engine, url, shutdown_event, loop, bg_tasks)
    tray = WindowsTrayController(
        callbacks=callbacks, initial_state=_build_tray_state(engine), backend=backend
    )
    if not await asyncio.to_thread(tray.start):
        err = _scrub_pii_text(tray.last_error or "unavailable")
        print(f"WARNING: System tray icon could not start ({err}).", file=sys.stderr, flush=True)
        return None, None, bg_tasks
    return tray, asyncio.create_task(_tray_refresh_loop(tray, engine, shutdown_event)), bg_tasks


async def _cancel_tasks_deferred(
    tasks: Sequence[asyncio.Task[Any]], cancelled: asyncio.CancelledError | None
) -> asyncio.CancelledError | None:
    for task in tasks:
        if not task.done():
            task.cancel()
            try:
                await task
            except asyncio.CancelledError as exc:
                if not task.cancelled() and cancelled is None:
                    cancelled = exc
            except Exception as exc:
                print(
                    f"WARNING: Background task failed: {_scrub_pii_text(str(exc))}",
                    file=sys.stderr, flush=True,
                )
    return cancelled


async def _run_cleanup_step(
    label: str, coro: Any, cancelled: asyncio.CancelledError | None
) -> tuple[bool, asyncio.CancelledError | None]:
    try:
        await coro
        return True, cancelled
    except asyncio.CancelledError as exc:
        return False, exc if cancelled is None else cancelled
    except Exception as exc:
        print(f"WARNING: {label} failed: {_scrub_pii_text(str(exc))}", file=sys.stderr, flush=True)
        return False, cancelled


async def _teardown_serve(
    runner: web.AppRunner | None, dsx: DsxUdpServer | None,
    engine: DualSenseWorkbenchEngine | None, transport: ControllerTransport | None,
    *, tray_task: asyncio.Task[None] | None = None, tray: WindowsTrayController | None = None,
    tray_bg_tasks: set[asyncio.Task[None]] | None = None,
) -> None:
    cancelled: asyncio.CancelledError | None = None
    pending: list[asyncio.Task[Any]] = [t for t in (tray_task,) if t is not None]
    if tray_bg_tasks:
        pending.extend(list(tray_bg_tasks))
    cancelled = await _cancel_tasks_deferred(pending, cancelled)
    for label, coro in (
        ("Tray shutdown", asyncio.to_thread(tray.stop)) if tray is not None else ("", None),
        ("Web runner cleanup", runner.cleanup()) if runner is not None else ("", None),
        ("DSX UDP shutdown", dsx.stop()) if dsx is not None else ("", None),
    ):
        if coro is not None:
            _, cancelled = await _run_cleanup_step(label, coro, cancelled)
    engine_ok = False
    if engine is not None:
        engine_ok, cancelled = await _run_cleanup_step("Engine shutdown", engine.stop(), cancelled)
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
    tray: WindowsTrayController | None = None
    tray_task: asyncio.Task[None] | None = None
    tray_bg_tasks: set[asyncio.Task[None]] = set()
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
            raise _ServeStartupError(_scrub_pii_text(str(exc))) from exc
        site = web.TCPSite(runner, host=host, port=port)
        await site.start()
        url = _announce_server_ready(
            host, _resolve_bound_port(site, port), transport.device_info.product_name,
            open_browser=open_browser,
        )
        if enable_tray:
            tray, tray_task, tray_bg_tasks = await _start_tray_controller(
                engine, url, shutdown_event, asyncio.get_running_loop(), backend=tray_backend
            )
        await shutdown_event.wait()
    except (KeyboardInterrupt, asyncio.CancelledError):
        pass
    finally:
        shutdown_event.set()
        await _teardown_serve(
            runner, dsx, engine, transport,
            tray_task=tray_task, tray=tray, tray_bg_tasks=tray_bg_tasks,
        )


def _add_serve_subparser(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    p_srv = sub.add_parser("serve", help="Start local Web UI Dashboard and DSX UDP 6969 server")
    p_srv.add_argument("--host", default="127.0.0.1", help="Bind host (default 127.0.0.1)")
    p_srv.add_argument("--port", type=int, default=8765, help="HTTP Web UI port (default 8765)")
    p_srv.add_argument(
        "--udp-port", type=int, default=_DEFAULT_DSX_UDP_PORT,
        help="DSX Legacy UDP port (default 6969, 0 to disable)",
    )
    p_srv.add_argument("--mock", action="store_true", help="Force mock simulator transport")
    p_srv.add_argument(
        "--wire-mode", choices=("usb", "bluetooth"), default="usb",
        help="Simulated wire report mode when using --mock",
    )
    p_srv.add_argument("--no-browser", action="store_true", help="Do not auto-open browser")
    p_srv.add_argument(
        "--tray", action="store_true", help="Enable Windows system tray icon and quick menu"
    )
    p_srv.add_argument(
        "--minimized", action="store_true",
        help="Start minimized to system tray (implies --tray and --no-browser)",
    )
    p_srv.add_argument(
        "--dsu-port", type=int, default=0,
        help="Start CemuHook/DSU motion UDP server on port (e.g. 26760; 0 disabled)",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dualsense-bridge",
        description=(
            "MIT DualSense PC Software Adapter, Trigger Lab, Audio/Haptics DSP & DSX UDP Workbench"
        ),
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
    p_sync = sub.add_parser(
        "sync-catalogs",
        help="Fetch latest validated games/mods/guide catalogs from GitHub into user data dir",
    )
    p_sync.add_argument("--json", action="store_true", help="Output catalog sync status as JSON")
    return parser


def _cmd_sync_catalogs(as_json: bool) -> int:
    try:
        from dualsense_bridge.core.catalog_sync import CatalogManager

        manager = CatalogManager()
        status = asyncio.run(manager.sync_from_github())
    except ModuleNotFoundError as exc:
        return _print_missing_dependency(exc)
    except Exception as exc:
        print(
            f"ERROR: Catalog sync failed: {_scrub_pii_text(str(exc))}",
            file=sys.stderr,
            flush=True,
        )
        return 1
    if as_json:
        print(json.dumps(status, indent=2, ensure_ascii=True))
    else:
        print(
            f"Catalogs synced: {status['games_total']} games "
            f"(+{status['games_user']} custom), {status['mods_total']} mods "
            f"(+{status['mods_user']} custom)."
        )
    return 0


def _report_serve_error(exc: Exception, args: argparse.Namespace) -> int:
    if isinstance(exc, ModuleNotFoundError):
        return _print_missing_dependency(exc)
    msg = _scrub_pii_text(str(exc))
    if isinstance(exc, _HostValidationError):
        print(
            f"ERROR: {msg}\nHint: Use --host 127.0.0.1 (loopback only).",
            file=sys.stderr, flush=True,
        )
        return 2
    if isinstance(exc, _PortValidationError):
        hint = f"Hint: Use port 0 or 1..65535 (not reserved USB/IP port {RUDESKTOP_DEFAULT_PORT})."
        print(f"ERROR: {msg}\n{hint}", file=sys.stderr, flush=True)
        return 2
    if isinstance(exc, ValueError):
        print(f"ERROR: {msg}", file=sys.stderr, flush=True)
        return 2
    if isinstance(exc, OSError):
        alt_port, url = _suggest_alt_port(args.port), _format_http_url(args.host, args.port)
        print(
            f"ERROR: Could not bind Web UI on {url}: {msg}\n"
            f"Hint: Port {args.port} may already be in use. Retry with --port {alt_port}.",
            file=sys.stderr, flush=True,
        )
        return 1
    print(f"ERROR: DualSense Bridge failed to start: {msg}", file=sys.stderr, flush=True)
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
        asyncio.run(
            _run_serve(
                host=args.host, port=args.port, udp_port=args.udp_port, prefer_mock=prefer_mock,
                wire_mode=args.wire_mode, open_browser=open_browser, dsu_port=dsu_port,
                enable_tray=enable_tray,
            )
        )
    except KeyboardInterrupt:
        return 0
    except Exception as exc:
        exit_code = _report_serve_error(exc, args)
    if exit_code != 0 and pause_on_error:
        _maybe_pause_before_exit()
    return exit_code


def main(argv: Sequence[str] | None = None) -> int:
    effective_argv, double_clicked = _resolve_cli_argv(argv)
    parser = build_parser()
    args = parser.parse_args(effective_argv)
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
        print("Interrupted.", file=sys.stderr, flush=True)
        return 130
    return 0
