"""Command-line interface for DualSense Bridge (Layer 4, zero-install stdlib top-level)."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import webbrowser
from collections.abc import Sequence
from typing import TYPE_CHECKING

from dualsense_bridge import __version__
from dualsense_bridge.audio.playback import enumerate_winmm_audio_devices
from dualsense_bridge.audio.wasapi_com import (
    WasapiEndpointDescriptor,
    enumerate_wasapi_render_endpoints,
)
from dualsense_bridge.doctor.checks import run_diagnostics
from dualsense_bridge.protocol.triggers import TRIGGER_PRESETS
from dualsense_bridge.transport import (
    ConnectionMode,
    enumerate_dualsense_hid_devices,
    open_transport,
)

if TYPE_CHECKING:
    from aiohttp import web

    from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
    from dualsense_bridge.mods.dsx_udp import DsxUdpServer
    from dualsense_bridge.transport.base import ControllerTransport

_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})
_DEFAULT_DSX_UDP_PORT = 6969


def _print_missing_dependency(exc: ModuleNotFoundError) -> int:
    pkg = exc.name or "required dependency"
    print(
        f"ERROR: Missing runtime dependency '{pkg}'.\n"
        "Run: py -m pip install -e .\n"
        "(Note: 'doctor' and 'probe-hid' work zero-install using Python stdlib only.)",
        file=sys.stderr,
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
        print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
        return 1 if report.has_errors else 0

    print(
        f"DualSense Bridge Doctor | Windows Build {report.os_build} | "
        f"Recommended USB/IP port: {report.recommended_usbip_port}"
    )
    print("-" * 78)
    for item in report.items:
        badge = item.level.upper().ljust(5)
        print(f"[{badge}] {item.title} ({item.code})")
        print(f"        {item.summary}")
        if item.recommendation:
            print(f"        -> {item.recommendation}")
    print("-" * 78)
    print(f"Warnings: {report.warning_count} | Errors: {int(report.has_errors)}")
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


def _cmd_probe_hid() -> int:
    devices = enumerate_dualsense_hid_devices()
    print(f"DualSense HID devices found: {len(devices)}")
    for d in devices:
        print(
            f"  - {d.product_name} (VID=0x{d.vid:04X}, PID=0x{d.pid:04X}, "
            f"mode={d.connection_mode}, serial={d.serial or 'n/a'})"
        )
        extras = _format_device_extras(d)
        if extras:
            print(f"    details: {extras}")

    wasapi_render: list[WasapiEndpointDescriptor] = []
    wasapi_ok = False
    try:
        wasapi_render = enumerate_wasapi_render_endpoints()
        wasapi_ok = True
    except OSError as exc:
        print(
            f"WARNING: WASAPI render enumeration unavailable ({exc}); falling back to winmm.",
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

    audio = enumerate_winmm_audio_devices()
    ds_audio = [audio_ep for audio_ep in audio if audio_ep.is_dualsense]
    print(f"DualSense Audio endpoints found: {len(ds_audio)} (total system audio: {len(audio)})")
    for audio_ep in ds_audio:
        print(
            f"  - [{audio_ep.direction}] #{audio_ep.device_id}: "
            f"{audio_ep.name} ({audio_ep.channels} ch)"
        )
    return 0


def _cmd_trigger_test(preset_name: str, side: str, prefer_mock: bool) -> int:
    if preset_name not in TRIGGER_PRESETS:
        valid = ", ".join(sorted(TRIGGER_PRESETS))
        print(f"Unknown preset '{preset_name}'. Valid presets: {valid}", file=sys.stderr)
        return 2
    effect = TRIGGER_PRESETS[preset_name]
    transport = open_transport(prefer_mock=prefer_mock)
    try:
        engine = _build_engine(transport, explicit_mock=prefer_mock)
        wire = engine.apply_trigger(
            "left" if side == "left" else "right",
            effect,
            source="MANUAL_LAB",
        )
        dev = transport.device_info
        print(f"Device:   {dev.product_name} ({dev.connection_mode})")
        print(f"Preset:   {preset_name} ({effect.mode}) -> {side.upper()}")
        print(f"Curve:    {effect.sample_force_curve()}")
        print(f"Wire HEX: {wire.hex()} ({len(wire)} bytes)")
        return 0
    except ModuleNotFoundError as exc:
        return _print_missing_dependency(exc)
    finally:
        transport.close()


async def _start_dsx_udp(
    engine: DualSenseWorkbenchEngine, udp_port: int
) -> DsxUdpServer | None:
    if udp_port <= 0:
        return None
    from dualsense_bridge.mods.dsx_udp import DsxUdpServer

    dsx = DsxUdpServer(engine, host="127.0.0.1", port=udp_port)
    try:
        bound_udp = await dsx.start()
    except OSError as exc:
        print(f"WARNING: Could not bind DSX UDP port {udp_port}: {exc}", file=sys.stderr)
        return None
    print(f"DSX Legacy UDP Server listening on udp://127.0.0.1:{bound_udp}")
    return dsx


async def _run_serve(
    *,
    host: str,
    port: int,
    udp_port: int,
    prefer_mock: bool,
    wire_mode: ConnectionMode,
    open_browser: bool,
) -> None:
    if host not in _LOOPBACK_HOSTS:
        raise ValueError(
            f"DualSense Bridge Web UI must bind to a loopback host ({sorted(_LOOPBACK_HOSTS)}), "
            f"got {host!r}"
        )
    from aiohttp import web

    from dualsense_bridge.web.server import create_web_app

    transport = open_transport(prefer_mock=prefer_mock, mock_wire_mode=wire_mode)
    engine = _build_engine(transport, explicit_mock=prefer_mock)
    dsx: DsxUdpServer | None = None
    runner: web.AppRunner | None = None
    try:
        await engine.start(poll_hz=25.0)
        dsx = await _start_dsx_udp(engine, udp_port)
        app = create_web_app(engine, dsx)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, host=host, port=port)
        await site.start()
        host_url = f"[{host}]" if ":" in host else host
        url = f"http://{host_url}:{port}"
        print(f"DualSense Bridge Workbench running at {url} ({transport.device_info.product_name})")
        print("Press Ctrl+C to stop.")
        if open_browser:
            webbrowser.open(url)
        stop_event = asyncio.Event()
        await stop_event.wait()
    except (KeyboardInterrupt, asyncio.CancelledError):
        pass
    finally:
        if runner is not None:
            await runner.cleanup()
        if dsx is not None:
            await dsx.stop()
        await engine.stop()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dualsense-bridge",
        description=(
            "MIT DualSense PC Software Adapter, Trigger Lab, Audio/Haptics DSP & DSX UDP Workbench"
        ),
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_doc = sub.add_parser("doctor", help="Run read-only Windows environment diagnostics")
    p_doc.add_argument("--json", action="store_true", help="Output JSON report")

    sub.add_parser("probe-hid", help="List connected Sony DualSense HID and audio endpoints")

    p_trig = sub.add_parser("trigger-test", help="Encode and send a safe trigger preset")
    p_trig.add_argument("--preset", default="heavy_rifle", help="Preset name from TRIGGER_PRESETS")
    p_trig.add_argument("--side", choices=("left", "right"), default="right")
    p_trig.add_argument("--mock", action="store_true", help="Force mock simulator transport")

    p_srv = sub.add_parser("serve", help="Start local Web UI Dashboard and DSX UDP 6969 server")
    p_srv.add_argument("--host", default="127.0.0.1", help="Bind host (default 127.0.0.1)")
    p_srv.add_argument("--port", type=int, default=8765, help="HTTP Web UI port (default 8765)")
    p_srv.add_argument(
        "--udp-port",
        type=int,
        default=_DEFAULT_DSX_UDP_PORT,
        help="DSX Legacy UDP port (default 6969, 0 to disable)",
    )
    p_srv.add_argument("--mock", action="store_true", help="Force mock simulator transport")
    p_srv.add_argument(
        "--wire-mode",
        choices=("usb", "bluetooth"),
        default="usb",
        help="Simulated wire report mode when using --mock",
    )
    p_srv.add_argument("--no-browser", action="store_true", help="Do not auto-open browser")
    return parser


def _run_serve_cli(args: argparse.Namespace) -> int:
    try:
        asyncio.run(
            _run_serve(
                host=args.host,
                port=args.port,
                udp_port=args.udp_port,
                prefer_mock=bool(args.mock),
                wire_mode=args.wire_mode,
                open_browser=not bool(args.no_browser),
            )
        )
    except KeyboardInterrupt:
        return 0
    except ModuleNotFoundError as exc:
        return _print_missing_dependency(exc)
    except ValueError as exc:
        print(f"ERROR: {exc}\nHint: Use --host 127.0.0.1 (loopback only).", file=sys.stderr)
        return 2
    except OSError as exc:
        alt_port = args.port + 1 if 1 <= args.port < 65535 else 8766
        print(
            f"ERROR: Could not bind Web UI on http://{args.host}:{args.port}: {exc}\n"
            f"Hint: Port {args.port} may already be in use. Retry with --port {alt_port}.",
            file=sys.stderr,
        )
        return 1
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "doctor":
        return _cmd_doctor(as_json=bool(args.json))
    if args.command == "probe-hid":
        return _cmd_probe_hid()
    if args.command == "trigger-test":
        return _cmd_trigger_test(args.preset, args.side, prefer_mock=bool(args.mock))
    if args.command == "serve":
        return _run_serve_cli(args)
    return 0
