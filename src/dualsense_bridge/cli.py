"""Command-line interface for DS5SenseLink (Layer 4, zero-install stdlib top-level)."""

from __future__ import annotations

import argparse
import contextlib
import os
import pathlib
import sys
from collections.abc import Sequence
from typing import TYPE_CHECKING, Any

from dualsense_bridge import __version__

if TYPE_CHECKING:
    import asyncio

    from aiohttp import web

    from dualsense_bridge.audio.playback import AudioEndpointInfo
    from dualsense_bridge.audio.wasapi_com import WasapiEndpointDescriptor
    from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
    from dualsense_bridge.core.win32_tray import (
        TrayBackend,
        TrayCallbacks,
        TrayState,
        WindowsTrayController,
    )
    from dualsense_bridge.doctor.checks import DiagnosticReport
    from dualsense_bridge.mods.dsx_udp import DsxUdpServer
    from dualsense_bridge.protocol.triggers import TRIGGER_PRESETS  # noqa: F401
    from dualsense_bridge.transport.base import ConnectionMode, ControllerTransport, DeviceInfo

    _TrayBundle = tuple[
        WindowsTrayController | None, asyncio.Task[None] | None, set[asyncio.Task[None]]]

RUDESKTOP_DEFAULT_PORT = 3240
_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})
_DEFAULT_DSX_UDP_PORT = 6969
_ENV_NO_BROWSER, _ENV_NO_PAUSE, _ENV_MOCK = (
    "DUALSENSE_NO_BROWSER", "DUALSENSE_NO_PAUSE", "DUALSENSE_MOCK")
_TRUTHY_ENV_VALUES: frozenset[str] = frozenset({"1", "true", "yes", "on"})


class _HostValidationError(ValueError): ...
class _PortValidationError(ValueError): ...
class _ServeStartupError(RuntimeError): ...


def __getattr__(name: str) -> Any:
    if name == "asyncio":
        import asyncio as _asyncio
        globals()["asyncio"] = _asyncio
        return _asyncio
    if name == "webbrowser":
        import webbrowser as _webbrowser
        globals()["webbrowser"] = _webbrowser
        return _webbrowser
    if name == "TRIGGER_PRESETS":
        from dualsense_bridge.protocol.triggers import TRIGGER_PRESETS as _PRESETS
        globals()["TRIGGER_PRESETS"] = _PRESETS
        return _PRESETS
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def _get_asyncio() -> Any:
    mod = globals().get("asyncio")
    return mod if mod is not None else __getattr__("asyncio")
def _open_browser_url(url: str) -> None:
    wb = globals().get("webbrowser") or __getattr__("webbrowser")
    wb.open(url)
def _open_ui_url(url: str, *, ui_open_mode: str | None = None) -> None:
    from dualsense_bridge.web._client_discovery import open_ui_url
    open_ui_url(url, ui_open_mode=ui_open_mode, open_browser=_open_browser_url)
def is_frozen() -> bool:
    from dualsense_bridge.paths import is_frozen as _impl
    return _impl()
def run_diagnostics() -> DiagnosticReport:
    from dualsense_bridge.doctor.checks import run_diagnostics as _impl
    return _impl()
def open_transport(
    *, prefer_mock: bool = False, mock_wire_mode: ConnectionMode = "usb"
) -> ControllerTransport:
    from dualsense_bridge.transport import open_transport as _impl
    return _impl(prefer_mock=prefer_mock, mock_wire_mode=mock_wire_mode)
def enumerate_dualsense_hid_devices() -> list[DeviceInfo]:
    from dualsense_bridge.transport import enumerate_dualsense_hid_devices as _impl
    return _impl()
def enumerate_wasapi_render_endpoints() -> list[WasapiEndpointDescriptor]:
    from dualsense_bridge.audio.wasapi_com import enumerate_wasapi_render_endpoints as _impl
    return _impl()
def enumerate_winmm_audio_devices() -> list[AudioEndpointInfo]:
    from dualsense_bridge.audio.playback import enumerate_winmm_audio_devices as _impl
    return _impl()
def _scrub_pii(text: str) -> str:
    from dualsense_bridge.doctor._scrub import scrub_pii_text
    return scrub_pii_text(text)
def _scrub_diag(value: Any) -> Any:
    from dualsense_bridge.doctor._scrub import scrub_diag_value
    return scrub_diag_value(value)
def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in _TRUTHY_ENV_VALUES


def _safe_print(text: str, *, file: Any = None, flush: bool = False) -> None:
    stream = sys.stdout if file is None else file
    if stream is None or getattr(stream, "closed", False):
        return
    try:
        print(text, file=stream, flush=flush)
    except UnicodeEncodeError:
        enc = getattr(stream, "encoding", None) or "ascii"
        safe = text.encode(enc, errors="replace").decode(enc, errors="replace")
        with contextlib.suppress(OSError):
            print(safe, file=stream, flush=flush)
    except OSError:
        return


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
            f"Invalid {flag} {value}: use 0 ({zero_desc}) or 1..65535 (not 3240).")
    if value == RUDESKTOP_DEFAULT_PORT:
        raise _PortValidationError(f"{label} 3240 is reserved for local USB/IP (e.g. RuDesktop).")
def _validate_serve_endpoint(
    host: str, port: int, udp_port: int, dsu_port: int = 0, udp_ttl: float = 5.0
) -> None:
    if host not in _LOOPBACK_HOSTS:
        raise _HostValidationError(
            f"Web UI must bind to a loopback host ({sorted(_LOOPBACK_HOSTS)}), got {host!r}")
    _validate_port("--port", "Port", port, "ephemeral")
    _validate_port("--udp-port", "UDP port", udp_port, "disabled")
    _validate_port("--dsu-port", "DSU port", dsu_port, "disabled")
    if udp_port > 0 and dsu_port > 0 and udp_port == dsu_port:
        raise _PortValidationError(f"--udp-port and --dsu-port cannot both use port {udp_port}.")
    from dualsense_bridge.mods._dsx_codec import _validate_ttl_seconds
    _validate_ttl_seconds(udp_ttl)
def _maybe_pause_before_exit(error_message: str = "") -> None:
    from dualsense_bridge._cli_runtime import notify_double_click_failure
    notify_double_click_failure(
        error_message or "DS5SenseLink failed to start.",
        no_pause=_env_flag(_ENV_NO_PAUSE), frozen=is_frozen(), err_fn=_err)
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
    """Verify every bound socket is loopback-only, uniform-port, and never port 3240."""
    import ipaddress
    bound_ports: set[int] = set()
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
        if isinstance(sn[1], int):
            if sn[1] == RUDESKTOP_DEFAULT_PORT:
                raise _PortValidationError(f"Bound TCP port {RUDESKTOP_DEFAULT_PORT} is reserved.")
            bound_ports.add(sn[1])
    if len(bound_ports) > 1:
        raise _PortValidationError(
            f"Dual-stack socket bound mismatched ports: {sorted(bound_ports)}"
        )
    return _resolve_bound_port(site, requested_port)
def _resolve_cli_argv(argv: Sequence[str] | None) -> tuple[Sequence[str] | None, bool]:
    """Default zero-arg frozen executable launches (double-click) to `serve --tray`."""
    if argv is None and is_frozen() and len(sys.argv) <= 1:
        return ["serve", "--tray"], True
    return argv, False
def _print_missing_dependency(exc: ModuleNotFoundError) -> int:
    pkg = _scrub_pii(exc.name or "required dependency")
    _err(f"ERROR: Missing runtime dependency '{pkg}'.\nRun: py -m pip install -e .\n"
         "(Note: 'doctor' and 'probe-hid' work zero-install using Python stdlib only.)")
    return 1
def _build_engine(
    transport: ControllerTransport, *, explicit_mock: bool
) -> DualSenseWorkbenchEngine:
    from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
    return DualSenseWorkbenchEngine(transport, explicit_mock=explicit_mock)
def _cmd_doctor(as_json: bool, *, as_markdown: bool = False, as_bundle: bool = False) -> int:
    import json
    try:
        report = run_diagnostics()
    except Exception as exc:
        err = _scrub_pii(str(exc))
        if as_json or as_bundle:
            doc = {"error": err, "has_errors": True, "error_count": 1, "warning_count": 0}
            _safe_print(json.dumps({**doc, "items": []}, indent=2, ensure_ascii=True))
        else:
            _err(f"ERROR: Doctor failed: {err}")
        return 1
    if as_bundle:
        from dualsense_bridge.doctor.diag_logging import format_doctor_support_bundle_json
        _safe_print(format_doctor_support_bundle_json(report, app_version=__version__))
        return 1 if report.has_errors else 0
    if as_markdown:
        from dualsense_bridge._cli_runtime import format_doctor_markdown_bundle
        _safe_print(str(format_doctor_markdown_bundle(
            report, app_version=__version__).get("markdown", "")).rstrip("\n"))
        return 1 if report.has_errors else 0
    if as_json:
        _safe_print(json.dumps(report.to_dict(), indent=2, ensure_ascii=True))
        return 1 if report.has_errors else 0
    _safe_print(f"DS5SenseLink Doctor | Windows Build {report.os_build} | "
                f"Recommended USB/IP port: {report.recommended_usbip_port}\n{'-' * 78}")
    for item in report.items:
        _safe_print(f"[{item.level.upper().ljust(5)}] {_scrub_pii(item.title)} ({item.code})\n"
                    f"        {_scrub_pii(item.summary)}")
        if item.recommendation:
            _safe_print(f"        -> {_scrub_pii(item.recommendation)}")
    _safe_print(f"{'-' * 78}\nWarnings: {report.warning_count} | Errors: {report.error_count}")
    return 1 if report.has_errors else 0
def _clean_cli_text(text: str) -> str:
    from dualsense_bridge._cli_runtime import clean_cli_text
    return clean_cli_text(text)
def _public_device_dict(dev: object) -> dict[str, Any]:
    from dualsense_bridge._cli_runtime import public_device_dict
    return public_device_dict(dev)
def _format_safe_wasapi_instance(instance_id: str) -> str:
    from dualsense_bridge._cli_runtime import format_safe_wasapi_instance
    return format_safe_wasapi_instance(instance_id)
def _format_device_extras(dev: object) -> str:
    from dualsense_bridge._cli_runtime import format_device_extras
    return format_device_extras(dev)


def _print_probe_audio() -> None:
    try:
        wasapi_render: list[WasapiEndpointDescriptor] | None = enumerate_wasapi_render_endpoints()
    except (OSError, RuntimeError) as exc:
        _err(f"WARNING: WASAPI render unavailable ({_scrub_pii(str(exc))}); falling back to winmm.")
        wasapi_render = None
    if wasapi_render is not None:
        ds_w = [ep for ep in wasapi_render if ep.is_dualsense]
        _safe_print(f"DualSense WASAPI Render endpoints (VID/PID verified): {len(ds_w)} "
                    f"(total render: {len(wasapi_render)})")
        for ep in ds_w:
            nm, inst = _clean_cli_text(ep.friendly_name or "Unnamed WASAPI Endpoint"), (
                _format_safe_wasapi_instance(ep.instance_id))
            _safe_print(f"  - [wasapi-render] {nm} (instance={inst})")
    try:
        audio = enumerate_winmm_audio_devices()
    except OSError as exc:
        _err(f"WARNING: winmm audio enumeration unavailable ({_scrub_pii(str(exc))}).")
        audio = []
    ds_a = [aep for aep in audio if aep.is_dualsense]
    _safe_print(f"DualSense Audio endpoints found: {len(ds_a)} (total system audio: {len(audio)})")
    for aep in ds_a:
        nm = _clean_cli_text(aep.name)
        _safe_print(f"  - [{aep.direction}] #{aep.device_id}: {nm} ({aep.channels} ch)")
def _cmd_probe_hid() -> int:
    try:
        devices = enumerate_dualsense_hid_devices()
    except OSError as exc:
        _err(f"ERROR: DualSense HID probe failed: {_scrub_pii(str(exc))}")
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
    presets = globals().get("TRIGGER_PRESETS") or __getattr__("TRIGGER_PRESETS")
    if preset_name not in presets:
        valid = ", ".join(sorted(presets))
        _err(f"Unknown preset '{_scrub_pii(preset_name)}'. Valid presets: {valid}")
        return 2
    effect, transport = presets[preset_name], None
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
        _err(f"ERROR: Trigger test failed: {_scrub_pii(str(exc))}")
        return 1
    finally:
        if transport is not None:
            with contextlib.suppress(Exception):
                transport.close()


async def _start_dsx_udp(
    engine: DualSenseWorkbenchEngine, udp_port: int, *, udp_ttl: float = 5.0
) -> DsxUdpServer | None:
    if udp_port <= 0:
        return None
    from dualsense_bridge.mods.dsx_udp import DsxUdpServer

    dsx = DsxUdpServer(engine, host="127.0.0.1", port=udp_port, ttl_seconds=udp_ttl)
    try:
        bound_udp = await dsx.start()
    except OSError as exc:
        _err(f"WARNING: Could not bind DSX UDP port {udp_port}: {_scrub_pii(str(exc))}")
        return None
    _safe_print(f"DSX Legacy UDP Server listening on udp://127.0.0.1:{bound_udp}", flush=True)
    return dsx


def _announce_server_ready(
    host: str, bound_port: int, product_name: str, *, open_browser: bool,
    ui_open_mode: str | None = None,
) -> str:
    url = _format_http_url(host, bound_port)
    _safe_print(f"DS5SenseLink Workbench running at {url} ({_clean_cli_text(product_name)})\n"
                "Press Ctrl+C to stop.", flush=True)
    if open_browser and bound_port > 0:
        try:
            _open_ui_url(url, ui_open_mode=ui_open_mode)
        except Exception as exc:
            wb = globals().get("webbrowser")
            if not isinstance(exc, (OSError, *((wb.Error,) if wb is not None else ()))):
                raise
            _err(f"WARNING: Could not open browser automatically: {_scrub_pii(str(exc))}")
    return url


async def _start_dsu_udp(engine: DualSenseWorkbenchEngine, dsu_port: int) -> bool:
    if dsu_port <= 0:
        return False
    try:
        status = await engine.start_dsu(host="127.0.0.1", port=dsu_port)
    except (OSError, ValueError) as exc:
        _err(f"WARNING: Could not bind DSU UDP port {dsu_port}: {_scrub_pii(str(exc))}")
        return False
    _safe_print(f"DSU Motion UDP Server listening on udp://127.0.0.1:{status['port']}", flush=True)
    return True
def _build_tray_state(engine: DualSenseWorkbenchEngine) -> TrayState:
    from dualsense_bridge.core.win32_tray import build_tray_state
    return build_tray_state(engine)
async def _tray_refresh_loop(
    tray: WindowsTrayController, engine: DualSenseWorkbenchEngine, shutdown_event: asyncio.Event
) -> None:
    from dualsense_bridge._cli_runtime import tray_refresh_loop
    await tray_refresh_loop(tray, engine, shutdown_event)
def _make_tray_callbacks(
    engine: DualSenseWorkbenchEngine, url: str, shutdown_event: asyncio.Event,
    loop: asyncio.AbstractEventLoop, bg_tasks: set[asyncio.Task[None]],
) -> TrayCallbacks:
    from dualsense_bridge._cli_runtime import make_tray_callbacks
    return make_tray_callbacks(
        engine, url, shutdown_event, loop, bg_tasks,
        open_url=_open_ui_url, open_browser_url=_open_browser_url)
async def _start_tray_controller(
    engine: DualSenseWorkbenchEngine, url: str, shutdown_event: asyncio.Event,
    loop: asyncio.AbstractEventLoop, *, backend: TrayBackend | None = None,
    own_dsx_port: int | None = None, catalog_games: Sequence[Any] | None = None,
) -> _TrayBundle:
    from dualsense_bridge._cli_runtime import start_tray_controller
    return await start_tray_controller(
        engine, url, shutdown_event, loop,
        open_url=_open_ui_url, open_browser_url=_open_browser_url, backend=backend,
        own_dsx_port=own_dsx_port, catalog_games=catalog_games)
async def _cancel_tasks_deferred(
    tasks: Sequence[asyncio.Task[Any]], cancelled: asyncio.CancelledError | None
) -> asyncio.CancelledError | None:
    from dualsense_bridge._cli_runtime import cancel_tasks_deferred
    return await cancel_tasks_deferred(tasks, cancelled)
async def _teardown_serve(
    runner: web.AppRunner | None, dsx: DsxUdpServer | None,
    engine: DualSenseWorkbenchEngine | None, transport: ControllerTransport | None,
    *, tray_task: asyncio.Task[None] | None = None, tray: WindowsTrayController | None = None,
    tray_bg_tasks: set[asyncio.Task[None]] | None = None, power_watcher: Any = None,
) -> None:
    from dualsense_bridge._cli_runtime import teardown_serve
    await teardown_serve(
        runner, dsx, engine, transport, tray_task=tray_task, tray=tray,
        tray_bg_tasks=tray_bg_tasks, power_watcher=power_watcher)
async def _setup_serve_runtime(
    *, prefer_mock: bool, wire_mode: ConnectionMode, udp_port: int, dsu_port: int,
    on_shutdown_request: Any = None, udp_ttl: float = 5.0,
) -> tuple[
    ControllerTransport | None, DualSenseWorkbenchEngine | None,
    DsxUdpServer | None, web.AppRunner | None,
]:
    from aiohttp import web

    from dualsense_bridge.web.server import create_web_app
    transport = engine = dsx = runner = None
    try:
        transport = open_transport(prefer_mock=prefer_mock, mock_wire_mode=wire_mode)
        engine = _build_engine(transport, explicit_mock=prefer_mock)
        await engine.start(poll_hz=25.0)
        dsx = await _start_dsx_udp(engine, udp_port, udp_ttl=udp_ttl)
        await _start_dsu_udp(engine, dsu_port)
        runner = web.AppRunner(
            create_web_app(engine, dsx, on_shutdown_request=on_shutdown_request))
        await runner.setup()
    except BaseException:
        await _teardown_serve(runner, dsx, engine, transport)
        raise
    return transport, engine, dsx, runner
async def _start_serve_sites(runner: web.AppRunner, host: str, port: int) -> int:
    from aiohttp import web
    if host == "localhost" and port == 0:
        v4_site = web.TCPSite(runner, host="127.0.0.1", port=0)
        await v4_site.start()
        bound = _verify_bound_sockets(v4_site, 0)
        with contextlib.suppress(OSError):
            v6_site = web.TCPSite(runner, host="::1", port=bound)
            await v6_site.start()
            _verify_bound_sockets(v6_site, bound)
        return bound
    site = web.TCPSite(runner, host=host, port=port)
    await site.start()
    return _verify_bound_sockets(site, port)
def _format_controller_banner_label(engine: DualSenseWorkbenchEngine) -> str:
    if engine.is_mock and not getattr(engine, "_explicit_mock", False):
        return "Standby - waiting for DualSense"
    raw = _public_device_dict(engine._transport.device_info).get("product_name") or "DualSense"
    return _clean_cli_text(str(raw))
async def _cleanup_partial_tray_bundle(
    engine: DualSenseWorkbenchEngine, tb: _TrayBundle
) -> None:
    tray, tray_task, tray_bg = tb
    pending: list[asyncio.Task[Any]] = [t for t in (tray_task,) if t is not None]
    if tray_bg:
        pending.extend(list(tray_bg))
    try:
        if pending:
            await _cancel_tasks_deferred(pending, None)
    finally:
        if tray is not None:
            with contextlib.suppress(Exception):
                engine.get_auto_chains().set_tray_notifier(None)
            with contextlib.suppress(Exception):
                tray.stop()
async def _bind_serve_site(
    runner: web.AppRunner, transport: ControllerTransport, engine: DualSenseWorkbenchEngine,
    *, host: str, port: int, open_browser: bool, enable_tray: bool,
    shutdown_event: asyncio.Event, tray_backend: TrayBackend | None,
    own_dsx_port: int | None = None, ui_open_mode: str | None = None,
) -> tuple[pathlib.Path | None, Any, _TrayBundle]:
    import asyncio

    from dualsense_bridge import _cli_runtime as _rt
    from dualsense_bridge.web.routes_catalog import APP_CATALOG_MANAGER_KEY
    from dualsense_bridge.web.routes_ops import APP_TRAY_KEY
    _ = transport
    bound = await _start_serve_sites(runner, host, port)
    rt_path: pathlib.Path | None = None
    pw: Any = None
    tb: _TrayBundle = (None, None, set())
    try:
        rt_path = _rt.write_runtime_state(host, bound)
        pw = _rt.start_power_events_watcher(engine)
        url = _announce_server_ready(
            host, bound, _format_controller_banner_label(engine),
            open_browser=open_browser, ui_open_mode=ui_open_mode)
        if enable_tray:
            app_obj = getattr(runner, "app", None)
            cat_mgr = app_obj.get(APP_CATALOG_MANAGER_KEY) if app_obj is not None else None
            cat_games = cat_mgr.games if cat_mgr is not None else engine.game_catalog
            tb = await _start_tray_controller(
                engine, url, shutdown_event, asyncio.get_running_loop(), backend=tray_backend,
                own_dsx_port=own_dsx_port, catalog_games=cat_games)
            if app_obj is not None and tb[0] is not None and isinstance(
                slot := app_obj.get(APP_TRAY_KEY), list
            ):
                if slot:
                    slot[0] = tb[0]
                else:
                    slot.append(tb[0])
        return rt_path, pw, tb
    except BaseException as exc:
        try:
            await _cleanup_partial_tray_bundle(engine, tb)
        finally:
            _rt.cleanup_partial_bind_state(pw, rt_path)
        if isinstance(exc, OSError):
            raise _ServeStartupError(_scrub_pii(str(exc))) from exc
        raise
def _uncancel_current_task() -> None:
    import asyncio
    cur = asyncio.current_task()
    while cur is not None and cur.cancelling() > 0:
        cur.uncancel()
def _acquire_serve_lock(
    host: str, port: int, *, open_browser: bool, ui_open_mode: str | None
) -> tuple[Any, bool]:
    from dualsense_bridge import _cli_runtime as _rt
    mutex, handed_off = _rt.acquire_serve_mutex(
        host, port, open_browser=open_browser,
        open_url=lambda u: _open_ui_url(u, ui_open_mode=ui_open_mode))
    if not handed_off and mutex is not None and mutex.already_running:
        raise _ServeStartupError(f"Another DS5SenseLink instance is already running ({port})")
    return mutex, handed_off
async def _run_serve(
    *, host: str, port: int, udp_port: int, prefer_mock: bool, wire_mode: ConnectionMode,
    open_browser: bool, dsu_port: int = 0, enable_tray: bool = False,
    tray_backend: TrayBackend | None = None, ui_open_mode: str | None = None, udp_ttl: float = 5.0,
) -> None:
    import asyncio

    from dualsense_bridge import _cli_runtime as _rt
    from dualsense_bridge.doctor.diag_logging import install_asyncio_exception_handler
    _validate_serve_endpoint(host, port, udp_port, dsu_port, udp_ttl)
    mutex, handed_off = _acquire_serve_lock(
        host, port, open_browser=open_browser, ui_open_mode=ui_open_mode)
    if handed_off:
        return
    transport = engine = dsx = runner = pw = rt_path = None
    tb: _TrayBundle = (None, None, set())
    shutdown_event, loop = asyncio.Event(), asyncio.get_running_loop()
    install_asyncio_exception_handler(loop)
    restore_signals = _rt.install_graceful_shutdown_hooks(loop, shutdown_event)
    try:
        try:
            transport, engine, dsx, runner = await _setup_serve_runtime(
                prefer_mock=prefer_mock, wire_mode=wire_mode, udp_port=udp_port,
                dsu_port=dsu_port, on_shutdown_request=shutdown_event.set, udp_ttl=udp_ttl)
        except OSError as exc:
            raise _ServeStartupError(_scrub_pii(str(exc))) from exc
        if runner is not None and transport is not None and engine is not None:
            dsx_p = dsx.bound_port if dsx is not None and dsx.is_running else None
            rt_path, pw, tb = await _bind_serve_site(
                runner, transport, engine, host=host, port=port, open_browser=open_browser,
                enable_tray=enable_tray, shutdown_event=shutdown_event, tray_backend=tray_backend,
                own_dsx_port=dsx_p, ui_open_mode=ui_open_mode)
            await shutdown_event.wait()
    except KeyboardInterrupt:
        pass
    except asyncio.CancelledError:
        _uncancel_current_task()
        raise
    finally:
        try:
            restore_signals()
            shutdown_event.set()
            if rt_path is not None:
                _rt.remove_runtime_state(path=rt_path)
            await _teardown_serve(runner, dsx, engine, transport, tray_task=tb[1], tray=tb[0],
                                  tray_bg_tasks=tb[2], power_watcher=pw)
        finally:
            if mutex is not None:
                mutex.release()
def _add_serve_subparser(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    p = sub.add_parser("serve", help="Start local Web UI Dashboard and DSX UDP 6969 server")
    p.add_argument("--host", default="127.0.0.1", help="Bind host (default 127.0.0.1)")
    p.add_argument("--port", type=int, default=8765, help="HTTP Web UI port (default 8765)")
    p.add_argument("--udp-port", type=int, default=_DEFAULT_DSX_UDP_PORT, help="DSX UDP (0=off)")
    p.add_argument(
        "--udp-ttl", type=float, default=5.0,
        help="DSX UDP override TTL in seconds (0=sticky until game exit/reset, default 5.0)",
    )
    p.add_argument("--mock", action="store_true", help="Force mock simulator transport")
    p.add_argument("--wire-mode", choices=("usb", "bluetooth"), default="usb", help="Wire mode")
    p.add_argument("--no-browser", action="store_true", help="Do not auto-open browser")
    ui_grp = p.add_mutually_exclusive_group()
    ui_grp.add_argument("--app-window", dest="ui_open_mode", action="store_const",
                        const="app_window", default=None, help="Open UI in --app= window")
    ui_grp.add_argument("--browser", dest="ui_open_mode", action="store_const",
                        const="browser", help="Open UI in default web browser tab")
    p.add_argument("--tray", action="store_true", help="Enable Windows system tray icon and menu")
    p.add_argument("--minimized", action="store_true", help="Start minimized to tray")
    p.add_argument("--dsu-port", type=int, default=0, help="DSU motion UDP port (0=off)")
    p.add_argument("--debug-log", action="store_true", default=argparse.SUPPRESS,
                   help="Write DEBUG diagnostic logs to user_data_dir()/logs/bridge.log")
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ds5-senselink",
        description="DS5SenseLink — MIT DualSense PC Adapter, Trigger Lab, Haptics & DSX Workbench")
    parser.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--debug-log", action="store_true",
                        help="Enable DEBUG diagnostic logging into user_data_dir()/logs/bridge.log")
    sub = parser.add_subparsers(dest="command", required=True)
    p_doc = sub.add_parser("doctor", help="Run read-only Windows environment diagnostics")
    p_doc.add_argument("--json", action="store_true", help="Output JSON report")
    p_doc.add_argument("--markdown", action="store_true", help="Output Zero-PII Markdown report")
    p_doc.add_argument("--bundle", action="store_true", help="Output Zero-PII Support Bundle JSON")
    sub.add_parser("probe-hid", help="List connected Sony DualSense HID and audio endpoints")
    p_trig = sub.add_parser("trigger-test", help="Encode and send a safe trigger preset")
    p_trig.add_argument("--preset", default="heavy_rifle", help="Preset name from TRIGGER_PRESETS")
    p_trig.add_argument("--side", choices=("left", "right"), default="right")
    p_trig.add_argument("--mock", action="store_true", help="Force mock simulator transport")
    _add_serve_subparser(sub)
    p_sync = sub.add_parser("sync-catalogs", help="Fetch latest validated catalogs from GitHub")
    p_sync.add_argument("--json", action="store_true", help="Output catalog sync status as JSON")
    p_auto = sub.add_parser("autostart", help="Inspect or configure Windows user-level autostart")
    p_auto.add_argument("action", choices=("status", "on", "off"), help="Autostart action")
    p_auto.add_argument("--port", type=int, default=8765, help="Bridge HTTP port")
    p_auto.add_argument("--json", action="store_true", help="Output JSON status")
    from dualsense_bridge.web.client import register_ctl_subparser
    register_ctl_subparser(sub)
    return parser
def _cmd_sync_catalogs(as_json: bool) -> int:
    import json
    try:
        from dualsense_bridge.core.catalog_sync import CatalogManager
        status = _get_asyncio().run(CatalogManager().sync_from_github())
    except ModuleNotFoundError as exc:
        return _print_missing_dependency(exc)
    except Exception as exc:
        _err(f"ERROR: Catalog sync failed: {_scrub_pii(str(exc))}")
        return 1
    safe_status: dict[str, Any] = _scrub_diag(status)
    if as_json:
        _safe_print(json.dumps(safe_status, indent=2, ensure_ascii=True))
    else:
        _safe_print(f"Catalogs synced: {safe_status['games_total']} games "
                    f"(+{safe_status['games_user']} custom), {safe_status['mods_total']} mods "
                    f"(+{safe_status['mods_user']} custom).")
    return 0
def _report_serve_error(exc: Exception, args: argparse.Namespace) -> tuple[int, str]:
    if isinstance(exc, ModuleNotFoundError):
        pkg = _scrub_pii(exc.name or "required dependency")
        return _print_missing_dependency(exc), f"Missing runtime dependency '{pkg}'."
    msg = _scrub_pii(str(exc))
    if isinstance(exc, _HostValidationError):
        code, text = 2, f"ERROR: {msg}\nHint: Use --host 127.0.0.1 (loopback only)."
    elif isinstance(exc, _PortValidationError):
        code, text = 2, f"ERROR: {msg}\nHint: Use port 0 or 1..65535 (not reserved USB/IP 3240)."
    elif isinstance(exc, ValueError):
        code, text = 2, f"ERROR: {msg}"
    elif isinstance(exc, OSError):
        alt, url = _suggest_alt_port(args.port), _format_http_url(args.host, args.port)
        code, text = 1, (f"ERROR: Could not bind Web UI on {url}: {msg}\n"
                         f"Hint: Port {args.port} may already be in use. Retry with --port {alt}.")
    else:
        code, text = 1, f"ERROR: DS5SenseLink failed to start: {msg}"
    _err(text)
    return code, text
def _run_serve_cli(args: argparse.Namespace, *, pause_on_error: bool = False) -> int:
    minimized = bool(getattr(args, "minimized", False))
    enable_tray = bool(getattr(args, "tray", False)) or minimized
    open_browser = not minimized and not bool(args.no_browser) and not _env_flag(_ENV_NO_BROWSER)
    prefer_mock = bool(args.mock) or _env_flag(_ENV_MOCK)
    ui_open_mode = getattr(args, "ui_open_mode", None)
    dsu_port, exit_code, err_msg = getattr(args, "dsu_port", 0), 0, ""
    udp_ttl = getattr(args, "udp_ttl", 5.0)
    asyncio_mod = _get_asyncio()
    try:
        _validate_serve_endpoint(args.host, args.port, args.udp_port, dsu_port, udp_ttl)
        from dualsense_bridge.doctor.diag_logging import diagnostic_logging_session
        with diagnostic_logging_session(debug_log=bool(getattr(args, "debug_log", False))):
            asyncio_mod.run(_run_serve(
                host=args.host, port=args.port, udp_port=args.udp_port, prefer_mock=prefer_mock,
                wire_mode=args.wire_mode, open_browser=open_browser, dsu_port=dsu_port,
                enable_tray=enable_tray, ui_open_mode=ui_open_mode, udp_ttl=udp_ttl))
    except (KeyboardInterrupt, asyncio_mod.CancelledError):
        return 0
    except Exception as exc:
        if pause_on_error and isinstance(exc, OSError):
            from dualsense_bridge._cli_runtime import handle_double_click_serve_error
            if handle_double_click_serve_error(
                exc, args.host, args.port, open_browser=open_browser,
                open_url=lambda u: _open_ui_url(u, ui_open_mode=ui_open_mode)):
                return 0
        exit_code, err_msg = _report_serve_error(exc, args)
    if exit_code != 0 and pause_on_error:
        _maybe_pause_before_exit(err_msg)
    return exit_code
def main(argv: Sequence[str] | None = None) -> int:
    if is_frozen():
        import multiprocessing
        multiprocessing.freeze_support()
    try:
        effective_argv, double_clicked = _resolve_cli_argv(argv)
        if is_frozen() and not double_clicked:
            from dualsense_bridge._cli_runtime import attach_parent_console_if_cli
            attach_parent_console_if_cli(argv, double_clicked=double_clicked, _frozen=True)
        from dualsense_bridge._cli_runtime import configure_cli_utf8_streams
        configure_cli_utf8_streams()
        args = build_parser().parse_args(effective_argv)
        if args.command == "serve":
            return _run_serve_cli(args, pause_on_error=double_clicked)
        if args.command == "doctor":
            return _cmd_doctor(as_json=bool(args.json), as_markdown=bool(args.markdown),
                               as_bundle=bool(getattr(args, "bundle", False)))
        if args.command == "probe-hid":
            return _cmd_probe_hid()
        if args.command == "trigger-test":
            return _cmd_trigger_test(
                args.preset, args.side, prefer_mock=bool(args.mock) or _env_flag(_ENV_MOCK))
        if args.command == "sync-catalogs":
            return _cmd_sync_catalogs(as_json=bool(args.json))
        if args.command == "autostart":
            from dualsense_bridge._cli_runtime import run_autostart_cli
            return run_autostart_cli(args.action, port=int(args.port), as_json=bool(args.json))
        if args.command == "ctl":
            from dualsense_bridge.web.client import run_ctl_command
            return run_ctl_command(args)
    except KeyboardInterrupt:
        _err("Interrupted.")
        return 130
    except ValueError as exc:
        _err(f"ERROR: {_scrub_pii(str(exc))}")
        return 2
    except Exception as exc:
        _err(f"ERROR: {_scrub_pii(str(exc)) or type(exc).__name__}")
        return 1
    return 0
