"""Stdlib-only CLI stdio, argparse action, legal display, and transport-open offload helpers."""

from __future__ import annotations

import argparse
import contextlib
import sys
from collections.abc import Callable, Sequence
from typing import Any

RUDESKTOP_DEFAULT_PORT = 3240
_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})
_DEFAULT_DSX_UDP_PORT = 6969


class _HostValidationError(ValueError): ...
class _PortValidationError(ValueError): ...
class _ServeStartupError(RuntimeError): ...


def format_http_url(host: str, port: int) -> str:
    host_url = f"[{host}]" if ":" in host and not host.startswith("[") else host
    return f"http://{host_url}:{port}"


def suggest_alt_port(port: int) -> int:
    if 1 <= port < 65535:
        alt = port + 1
        return alt + 1 if alt == RUDESKTOP_DEFAULT_PORT else alt
    return 8766


def validate_port(flag: str, label: str, value: Any, zero_desc: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or not (0 <= value <= 65535):
        raise _PortValidationError(
            f"Invalid {flag} {value}: use 0 ({zero_desc}) or 1..65535 (not 3240).")
    if value == RUDESKTOP_DEFAULT_PORT:
        raise _PortValidationError(f"{label} 3240 is reserved for local USB/IP (e.g. RuDesktop).")


def validate_serve_endpoint(
    host: str, port: int, udp_port: int, dsu_port: int = 0, udp_ttl: float = 5.0
) -> None:
    if host not in _LOOPBACK_HOSTS:
        raise _HostValidationError(
            f"Web UI must bind to a loopback host ({sorted(_LOOPBACK_HOSTS)}), got {host!r}")
    validate_port("--port", "Port", port, "ephemeral")
    validate_port("--udp-port", "UDP port", udp_port, "disabled")
    validate_port("--dsu-port", "DSU port", dsu_port, "disabled")
    if udp_port > 0 and dsu_port > 0 and udp_port == dsu_port:
        raise _PortValidationError(f"--udp-port and --dsu-port cannot both use port {udp_port}.")
    from dualsense_bridge.mods._dsx_codec import _validate_ttl_seconds
    _validate_ttl_seconds(udp_ttl)


def add_serve_subparser(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    p = sub.add_parser("serve", help="Start local Web UI Dashboard and DSX UDP 6969 server")
    p.add_argument("--host", default="127.0.0.1", help="Bind host (default 127.0.0.1)")
    p.add_argument("--port", type=int, default=8765, help="HTTP Web UI port (default 8765)")
    p.add_argument("--udp-port", type=int, default=_DEFAULT_DSX_UDP_PORT, help="DSX UDP (0=off)")
    p.add_argument(
        "--udp-ttl", type=float, default=5.0, action=_ExplicitFloatAction,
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


class _ExplicitFloatAction(argparse.Action):
    def __call__(self, parser: Any, namespace: Any, values: Any, option_string: Any = None) -> None:
        setattr(namespace, self.dest, values)
        setattr(namespace, f"{self.dest}_explicit", True)


class _LicensesAction(argparse.Action):
    def __init__(
        self, option_strings: Sequence[str], dest: str = argparse.SUPPRESS,
        default: Any = argparse.SUPPRESS, help: str | None = None,
    ) -> None:
        super().__init__(
            option_strings=option_strings, dest=dest, default=default, nargs=0, help=help
        )

    def __call__(
        self, parser: argparse.ArgumentParser, namespace: Any, values: Any,
        option_string: Any = None,
    ) -> None:
        _ = (namespace, values, option_string)
        cmd_licenses()
        parser.exit(0)


def _is_interactive_tty(stream: Any) -> bool:
    if stream is None:
        return False
    with contextlib.suppress(ValueError, OSError, AttributeError):
        return bool(stream.isatty())
    return False


def configure_cli_utf8_streams() -> None:
    """Reconfigure redirected/piped stdio streams to UTF-8 (stdlib-only, zero heavy imports)."""
    for stream in (sys.stdout, sys.stderr):
        if stream is None or bool(getattr(stream, "closed", False)) or _is_interactive_tty(stream):
            continue
        reconfig = getattr(stream, "reconfigure", None)
        if callable(reconfig):
            with contextlib.suppress(OSError, ValueError, AttributeError):
                reconfig(encoding="utf-8", errors="replace")


def safe_print(text: str, *, file: Any = None, flush: bool = False) -> None:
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


_safe_print = safe_print


def cmd_licenses(*, as_json: bool = False) -> int:
    from dualsense_bridge.legal import format_legal_bundle_text, load_legal_documents

    if as_json:
        import json

        safe_print(json.dumps(load_legal_documents(), indent=2, ensure_ascii=True))
    else:
        safe_print(format_legal_bundle_text().rstrip("\n"))
    return 0


async def open_transport_offloaded(
    open_fn: Callable[..., Any],
    asyncio_mod: Any,
    *,
    prefer_mock: bool,
    wire_mode: Any,
) -> Any:
    import threading

    lock = threading.Lock()
    state: dict[str, Any] = {"aborted": False, "tx": None}

    def _open_guarded() -> Any:
        tx = open_fn(prefer_mock=prefer_mock, mock_wire_mode=wire_mode)
        with lock:
            if state["aborted"]:
                close_now = True
            else:
                state["tx"], close_now = tx, False
        if close_now:
            with contextlib.suppress(Exception):
                tx.close()
            raise RuntimeError("Serve startup aborted during transport open")
        return tx

    try:
        tx_res = await asyncio_mod.to_thread(_open_guarded)
        with lock:
            state["tx"] = None
        return tx_res
    except BaseException:
        with lock:
            state["aborted"] = True
            leaked = state["tx"]
            state["tx"] = None
        if leaked is not None:
            with contextlib.suppress(Exception):
                await asyncio_mod.to_thread(leaked.close)
        raise
