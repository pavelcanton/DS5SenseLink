"""Tier-1 regression suite (Part 1/2) for Crystal Clean v7 lane L5_WEB_STATIC_UI_QW.

Covers Spec IDs BUG-019, BUG-020, BUG-071, BUG-072, CONCURRENCY-044..048,
and UX-001..003 using real Chromium/Edge via Playwright against a live aiohttp
static+API+WebSocket server on 127.0.0.1:0.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import re
import threading
from collections.abc import Generator
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

import pytest
from aiohttp import web

if TYPE_CHECKING:
    from playwright.sync_api import Browser, BrowserContext, Page

REPO_ROOT = Path(__file__).resolve().parent.parent
STATIC_DIR = REPO_ROOT / "src" / "dualsense_bridge" / "web" / "static"
CYRILLIC_RE = re.compile(r"[А-Яа-яЁё]")
RGB_RE = re.compile(
    r"rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)(?:\s*,\s*([0-9.]+))?\s*\)"
)


def srgb_lin(ch: int) -> float:
    v = ch / 255.0
    return v / 12.92 if v <= 0.04045 else ((v + 0.055) / 1.055) ** 2.4


def rel_lum(rgb: tuple[int, int, int]) -> float:
    return 0.2126 * srgb_lin(rgb[0]) + 0.7152 * srgb_lin(rgb[1]) + 0.0722 * srgb_lin(rgb[2])


def contrast_ratio(fg: tuple[int, int, int], bg: tuple[int, int, int]) -> float:
    l1, l2 = rel_lum(fg), rel_lum(bg)
    hi, lo = (l1, l2) if l1 >= l2 else (l2, l1)
    return (hi + 0.05) / (lo + 0.05)


def parse_rgb(css_color: str) -> tuple[int, int, int, float]:
    m = RGB_RE.search(css_color or "")
    if not m:
        raise ValueError(f"Unparseable CSS color: {css_color!r}")
    alpha = float(m.group(4)) if m.group(4) is not None else 1.0
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)), alpha)


def blend_over(
    fg: tuple[int, int, int, float], bg: tuple[int, int, int]
) -> tuple[int, int, int]:
    a = max(0.0, min(1.0, fg[3]))
    return (
        round(fg[0] * a + bg[0] * (1.0 - a)),
        round(fg[1] * a + bg[1] * (1.0 - a)),
        round(fg[2] * a + bg[2] * (1.0 - a)),
    )


def hex_to_rgb(hx: str) -> tuple[int, int, int]:
    c = hx.strip().lstrip("#")
    return (int(c[0:2], 16), int(c[2:4], 16), int(c[4:6], 16))


def apply_brightness(rgb: tuple[int, int, int], factor: float) -> tuple[int, int, int]:
    return (
        min(255, round(rgb[0] * factor)),
        min(255, round(rgb[1] * factor)),
        min(255, round(rgb[2] * factor)),
    )


def _slot_entry(slot_id: int, connected: bool, bat: int | None) -> dict[str, Any]:
    return {
        "slot_id": slot_id,
        "connected": connected,
        "connection_mode": "usb" if connected else "none",
        "profile_id": "default",
        "battery_percent": bat,
    }


def default_snapshot() -> dict[str, Any]:
    return {
        "connected": True,
        "is_mock": False,
        "explicit_mock": False,
        "connection_mode": "usb",
        "device_revision": "BDM-050",
        "battery_percent": 85,
        "battery_status": "discharging",
        "manual_pause": False,
        "ds5_dongle": {"detected": False, "firmware_version": None, "rssi_dbm": None},
        "arbitration": {
            "active_source": "GAME_AUTO",
            "connection_mode": "usb",
            "direct_hid_yield_games": [],
        },
        "active_game": None,
        "active_profile_id": "default",
        "input": {
            "l2": 0,
            "r2": 0,
            "lx": 128,
            "ly": 128,
            "rx": 128,
            "ry": 128,
            "buttons_0": 0,
            "buttons_1": 0,
            "buttons_2": 0,
            "gyro": [0, 0, 0],
            "accel": [0, 0, 8192],
        },
        "output": {
            "lightbar_rgb": [0, 112, 243],
            "player_leds": 1,
            "left_curve": [0] * 10,
            "right_curve": [0] * 10,
            "l2_trigger": {"mode": "off", "forces": [0] * 10},
            "r2_trigger": {"mode": "off", "forces": [0] * 10},
            "rumble_left": 0,
            "rumble_right": 0,
        },
        "audio": {
            "live_haptics": {"running": False, "paused": False, "rms": 0.0, "peak": 0.0},
            "haptics_config": {"intensity": 0.75, "transient_boost": 0.35, "center_duck": 0.25},
        },
        "audio_trigger": {
            "config": {
                "enabled": False,
                "target": "r2",
                "effect_style": "recoil",
                "threshold": 0.35,
                "delta": 0.15,
                "strength": 6,
                "cooldown_ms": 80,
                "pulse_ms": 45,
                "bt_max_hz": 25,
                "release_gate": 0.2,
                "require_ads": False,
            },
            "pulse_count": 0,
            "rate_limited": 0,
            "max_hz": 25,
        },
        "easy": {
            "preset": "auto",
            "haptics_intensity": 0.75,
            "playground_active": False,
            "r2_deferred": False,
            "manual_pause": False,
        },
        "conflicts": {"count": 0, "items": []},
        "dsx": {"running": False, "rx_packets": 0, "rejected": 0, "blocked_opcodes": 0},
        "dsu": {"running": False, "port": 26760},
        "health_lab": {
            "standby": True,
            "connected": False,
            "passport": {"grade": "A", "samples": 10},
        },
        "power_guardian": {
            "enabled": True,
            "idle_minutes": 15,
            "can_disconnect_bt": False,
            "bt_connected": False,
            "eco_active": False,
        },
        "hardware_deck": {"enabled": False, "actions_total": 0},
        "led_effects": {"mode": "solid", "brightness": 80},
        "multi_pad": {
            "active_slot": 0,
            "max_slots": 4,
            "connected_count": 3,
            "slots": [
                _slot_entry(0, True, 90),
                _slot_entry(1, True, 80),
                _slot_entry(2, True, 70),
                _slot_entry(3, False, None),
            ],
        },
        "process_loopback": {"supported": False, "target_pid": None, "target_exe": ""},
        "wiretap": {
            "enabled": False,
            "buffered_count": 0,
            "latest_seq": 0,
            "dropped_total": 0,
            "events": [],
        },
        "trigger_detents": {"enabled": False},
        "reactive_triggers": {"enabled": False},
    }


@dataclass
class RequestGate:
    method: str
    path: str
    status: int = 200
    body: dict[str, Any] | None = None
    entered: threading.Event = field(default_factory=threading.Event)
    release: threading.Event = field(default_factory=threading.Event)
    consumed: bool = False


class LiveUiServer:
    """Real aiohttp HTTP + WebSocket server on 127.0.0.1:0 serving static UI assets."""

    def __init__(self) -> None:
        self.reset_state()
        self._loop = asyncio.new_event_loop()
        self._ready = threading.Event()
        self._stop_ev: asyncio.Event | None = None
        self._ws_clients: set[web.WebSocketResponse] = set()
        self.port = 0
        self._thread = threading.Thread(target=self._run_thread, daemon=True)
        self._thread.start()
        if not self._ready.wait(timeout=10.0):
            raise RuntimeError("Live UI server failed to bind")

    def reset_state(self) -> None:
        for g in getattr(self, "_gates", []):
            g.release.set()
        self.state: dict[str, Any] = default_snapshot()
        self.requests: list[tuple[str, str, Any]] = []
        self._gates: list[RequestGate] = []
        self.dongle_status: dict[str, Any] = {
            "connection_kind": "none",
            "pico_bootsel_detected": False,
            "pico_usb_detected": False,
        }
        self.autostart_status: dict[str, Any] = {
            "enabled": False,
            "disabled_in_task_manager": False,
            "stale_path": False,
        }
        self.smart_games: list[dict[str, Any]] = [
            {
                "game_id": "rdr2",
                "name": "Red Dead Redemption 2",
                "launcher": "Steam",
                "profile_id": "western_rdr2",
                "profile_name": "Вестерн (RDR2)",
                "yield_on_usb": False,
                "mods": [
                    {
                        "id": "rdr2_dsx_oldkrab",
                        "name": "RDR2 DualSense (OldKrab)",
                        "installed": True,
                        "update_available": True,
                        "story_only": True,
                        "tier": "tier1_auto",
                        "requires": ["scripthook_rdr2"],
                        "page_url": "https://github.com/example/rdr2-dsx",
                    },
                    {
                        "id": "scripthook_rdr2",
                        "name": "ScriptHook RDR2",
                        "installed": False,
                        "story_only": True,
                        "tier": "tier2_manual",
                        "page_url": "https://www.nexusmods.com/reddeadredemption2/mods/1",
                    },
                ],
            },
            {
                "game_id": "cyberpunk2077",
                "name": "Cyberpunk 2077",
                "launcher": "GOG",
                "profile_id": "shooter",
                "profile_name": "Шутер",
                "yield_on_usb": False,
                "mods": [],
            },
        ]
        self.mod_offer: dict[str, Any] | None = {
            "game_id": "rdr2",
            "game_title": "Red Dead Redemption 2",
            "mod_id": "rdr2_dsx_oldkrab",
            "mod_name": "RDR2 DualSense (OldKrab)",
            "tier": "tier2_manual",
            "page_url": "https://www.nexusmods.com/reddeadredemption2/mods/2",
            "perks": ["адаптивные курки", "вибрация"],
        }
        self.unknown_app: dict[str, Any] | None = {
            "exe_name": "UnknownGame.exe",
            "window_title": "Unknown Game",
        }
        self.scan_dirs: list[dict[str, str]] = [
            {"id": "dir_1", "label": "D:\\GamesLibrary"},
            {"id": "dir_2", "label": "E:\\MoreGames"},
        ]
        self.profiles: list[dict[str, Any]] = [
            {
                "id": "default", "name": "Сбалансированный", "builtin": True,
                "description": "Универсальный профиль",
                "left_trigger": {"mode": "off"}, "right_trigger": {"mode": "off"},
            },
            {
                "id": "souls_heavy",
                "name": "Souls и тяжёлый ближний бой (Elden Ring / Wukong)",
                "builtin": True, "description": "Тяжёлые удары и парирование",
                "left_trigger": {"mode": "feedback"}, "right_trigger": {"mode": "weapon"},
            },
            {
                "id": "custom_test", "name": "Мой кастомный", "builtin": False,
                "origin": "custom", "description": "Пользовательский",
                "left_trigger": {"mode": "off"}, "right_trigger": {"mode": "off"},
            },
        ]
        self.catalog_games: list[dict[str, Any]] = [
            {
                "id": "rdr2",
                "title": "Red Dead Redemption 2",
                "exe_names": ["RDR2.exe"],
                "passthrough_mode": "profile",
                "profile_id": "souls_heavy",
                "notes": "Western DualSense",
                "source": "builtin",
            },
            {
                "id": "cyberpunk2077",
                "title": "Cyberpunk 2077",
                "exe_names": ["Cyberpunk2077.exe"],
                "passthrough_mode": "profile",
                "profile_id": "souls_heavy",
                "notes": "Custom user game",
                "source": "user",
            },
        ]
        self.mods_catalog: list[dict[str, Any]] = [
            {
                "id": "rdr2_dsx_oldkrab",
                "name": "RDR2 DualSense (OldKrab)",
                "game_id": "rdr2",
                "tier": "github_release",
                "story_only": True,
                "recommended": True,
                "page_url": "https://github.com/example/rdr2-dsx",
                "notes": "DualSense mod for RDR2",
            },
            {
                "id": "cp77_nexus_mod",
                "name": "CP77 DualSense Real Triggers",
                "game_id": "cyberpunk2077",
                "tier": "nexusmods",
                "story_only": False,
                "page_url": "https://www.nexusmods.com/cyberpunk2077/mods/99",
                "notes": "Nexus ZIP mod",
            },
        ]
        self.doctor_items: list[dict[str, Any]] = [
            {
                "code": "DUALSENSE_HAPTICS_ENDPOINT_HEALTH",
                "title": "DUALSENSE_HAPTICS_ENDPOINT_HEALTH",
                "level": "warn",
                "message": "Проверка аудиоканала хаптики",
                "fix_hint": "Выберите DualSense Wireless Controller",
            },
        ]
        self.desktop_prefs: dict[str, Any] = {
            "launch_mode": "app",
            "global_hotkey_bindings": {
                "pause": "Ctrl+Alt+F9",
                "cycle_preset": "Ctrl+Alt+F10",
                "toggle_haptics": "Ctrl+Alt+F11",
            },
        }
        self.wiretap_events: list[dict[str, Any]] = [
            {"id": 1, "ts": 1.0, "channel": "hid_out", "summary": "EVT_1"},
            {"id": 2, "ts": 2.0, "channel": "hid_out", "summary": "EVT_2"},
        ]
        self.mock_mode_status = 200

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def add_gate(
        self,
        method: str,
        path: str,
        *,
        status: int = 200,
        body: dict[str, Any] | None = None,
    ) -> RequestGate:
        gate = RequestGate(method=method.upper(), path=path, status=status, body=body)
        self._gates.append(gate)
        return gate

    def clear_requests(self) -> None:
        self.requests.clear()

    def push_ws(self, snap: dict[str, Any] | None = None) -> None:
        payload = json.dumps({"type": "telemetry", "data": snap or self.state})

        async def _broadcast() -> None:
            for ws in list(self._ws_clients):
                if not ws.closed:
                    with contextlib.suppress(Exception):
                        await ws.send_str(payload)

        fut = asyncio.run_coroutine_threadsafe(_broadcast(), self._loop)
        fut.result(timeout=5.0)

    def _run_thread(self) -> None:
        asyncio.set_event_loop(self._loop)
        self._loop.run_until_complete(self._serve())

    async def _serve(self) -> None:
        self._stop_ev = asyncio.Event()
        app = web.Application()
        app.router.add_get("/", self._handle_index)
        app.router.add_get("/overlay", self._handle_overlay)
        app.router.add_get("/ws", self._handle_ws)
        app.router.add_static("/static", STATIC_DIR)
        app.router.add_route("*", "/api/{tail:.*}", self._handle_api)

        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        srv_obj = getattr(site, "_server", None)
        if srv_obj is None or not srv_obj.sockets:
            raise RuntimeError("aiohttp TCPSite has no bound socket")
        self.port = srv_obj.sockets[0].getsockname()[1]
        self._ready.set()
        await self._stop_ev.wait()
        for ws in list(self._ws_clients):
            with contextlib.suppress(Exception):
                await ws.close()
        await runner.cleanup()

    def close(self) -> None:
        for g in self._gates:
            g.release.set()
        if self._stop_ev is not None:
            self._loop.call_soon_threadsafe(self._stop_ev.set)
        self._thread.join(timeout=10.0)
        if not self._loop.is_running():
            self._loop.close()

    async def _handle_index(self, _request: web.Request) -> web.StreamResponse:
        return web.FileResponse(STATIC_DIR / "index.html")

    async def _handle_overlay(self, _request: web.Request) -> web.StreamResponse:
        return web.FileResponse(STATIC_DIR / "overlay.html")

    async def _handle_ws(self, request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        self._ws_clients.add(ws)
        try:
            await ws.send_str(json.dumps({"type": "telemetry", "data": self.state}))
            async for _msg in ws:
                pass
        finally:
            self._ws_clients.discard(ws)
        return ws

    async def _handle_api(self, request: web.Request) -> web.Response:
        path = request.path
        method = request.method.upper()
        body: Any = None
        if method in ("POST", "PUT", "DELETE"):
            raw = await request.read()
            if raw:
                with contextlib.suppress(Exception):
                    body = json.loads(raw.decode("utf-8"))
        self.requests.append((method, path, body))

        for gate in self._gates:
            if not gate.consumed and gate.method == method and gate.path == path:
                gate.consumed = True
                gate.entered.set()
                await asyncio.to_thread(gate.release.wait, 10.0)
                if gate.status >= 400:
                    err_body = gate.body or {"error": f"status_{gate.status}"}
                    return web.json_response(
                        {"ok": False, **err_body},
                        status=gate.status,
                        headers={"Cache-Control": "no-store"},
                    )
                if gate.body is not None:
                    return web.json_response(
                        {"ok": True, "data": gate.body},
                        status=gate.status,
                        headers={"Cache-Control": "no-store"},
                    )
                break

        return self._dispatch_api(method, path, body)

    def _ok(self, data: Any, status: int = 200) -> web.Response:
        return web.json_response(
            {"ok": True, "data": data},
            status=status,
            headers={"Cache-Control": "no-store"},
        )

    def _dispatch_api(self, method: str, path: str, body: Any) -> web.Response:
        if path == "/api/csrf-token":
            return self._ok({"csrf_token": "test-csrf-token"})
        if path == "/api/state":
            return self._ok({**self.state, "csrf_token": "test-csrf-token"})
        if path == "/api/easy/status":
            return self._ok(
                {
                    "preset": self.state["easy"]["preset"],
                    "dongle": self.dongle_status,
                    "autostart": self.autostart_status,
                    "conflicts": self.state["conflicts"],
                    "paused": self.state["manual_pause"],
                    "mod_suggestion": self.mod_offer,
                    "unknown_game_candidate": self.unknown_app,
                }
            )
        if path == "/api/easy/games/smart":
            return self._ok({"games": self.smart_games})
        if path == "/api/easy/scan-dirs":
            if method == "DELETE" and isinstance(body, dict):
                did = body.get("id")
                self.scan_dirs = [d for d in self.scan_dirs if d.get("id") != did]
            return self._ok({"dirs": self.scan_dirs})
        if path == "/api/games/scan":
            return self._ok(
                {
                    "installed_games": [
                        {
                            "game_id": "rdr2",
                            "title": "Red Dead Redemption 2",
                            "launcher": "Steam",
                            "install_label": "Steam · RDR2",
                        },
                        {
                            "game_id": "cyberpunk2077",
                            "title": "Cyberpunk 2077",
                            "launcher": "GOG",
                            "install_label": "GOG · CP77",
                        },
                    ]
                }
            )
        if path == "/api/games/running-candidates":
            return self._ok(
                {"candidates": [{"exe_name": "EldenRing.exe", "title": "ELDEN RING"}]}
            )
        if path == "/api/catalog/games":
            return self._ok({"games": self.catalog_games})
        if path.startswith("/api/catalog/games/") and method == "DELETE":
            gid = path.rsplit("/", 1)[-1]
            self.catalog_games = [g for g in self.catalog_games if g["id"] != gid]
            return self._ok({"deleted": gid})
        if path == "/api/profiles":
            return self._ok({"profiles": self.profiles, "games": self.catalog_games})
        if path.startswith("/api/profiles/") and method == "DELETE":
            pid = path.rsplit("/", 1)[-1]
            self.profiles = [p for p in self.profiles if p["id"] != pid]
            return self._ok({"deleted": pid})
        if path == "/api/mods/catalog":
            staged = [
                {
                    "mod_id": "rdr2_dsx_oldkrab",
                    "filename": "rdr2_dsx_oldkrab.zip",
                    "size_bytes": 4096,
                    "sha256": "a" * 64,
                    "sha256_verified": True,
                }
            ]
            return self._ok({"mods": self.mods_catalog, "staged": staged})
        if path == "/api/mods/health":
            return self._ok({"items": []})
        if path == "/api/mods/updates":
            return self._ok(
                {
                    "items": [
                        {
                            "mod_id": "rdr2_dsx_oldkrab",
                            "update_available": True,
                            "latest_version": "2.0",
                        }
                    ]
                }
            )
        if path == "/api/mods/preview":
            tgt = (body or {}).get("target_dir") or "D:\\Resolved\\RDR2"
            return self._ok(
                {
                    "target_dir": tgt,
                    "files_count": 3,
                    "overwrite_count": 1,
                    "story_only": True,
                    "anti_cheat_warning": "Story-Only: не заходите в Online с модом.",
                    "overlaps": [],
                }
            )
        if path == "/api/doctor":
            return self._ok(
                {
                    "items": self.doctor_items,
                    "checks": self.doctor_items,
                    "summary": {"ok": 5, "warn": 1, "error": 0},
                }
            )
        if path == "/api/desktop-prefs":
            if method == "POST" and isinstance(body, dict):
                self.desktop_prefs.update(body)
            return self._ok({"desktop_prefs": self.desktop_prefs})
        if path == "/api/mock/mode":
            if self.mock_mode_status != 200:
                return web.json_response(
                    {"ok": False, "error": "unavailable"}, status=self.mock_mode_status
                )
            en = bool((body or {}).get("enabled", False))
            self.state["is_mock"] = en
            self.state["explicit_mock"] = en
            return self._ok({"state": self.state})
        if path == "/api/audio-trigger":
            if method == "POST" and isinstance(body, dict):
                self.state["audio_trigger"]["config"].update(body)
            return self._ok(self.state["audio_trigger"])
        if path == "/api/power-guardian":
            return self._ok(
                {
                    "power_guardian": self.state["power_guardian"],
                    "led_effects": self.state["led_effects"],
                }
            )
        if path in ("/api/hardware-deck", "/api/hardware-deck/config"):
            if method == "POST" and isinstance(body, dict):
                self.state["hardware_deck"].update(body)
            return self._ok({"hardware_deck": self.state["hardware_deck"]})
        if path == "/api/controllers":
            return self._ok({"multi_pad": self.state["multi_pad"]})
        if path == "/api/controllers/active-slot" and isinstance(body, dict):
            self.state["multi_pad"]["active_slot"] = int(body.get("slot_id", 0))
            return self._ok({"multi_pad": self.state["multi_pad"]})
        if path == "/api/controllers/slot-profile":
            return self._ok({"multi_pad": self.state["multi_pad"]})
        if path == "/api/audio/processes":
            return self._ok(
                {"processes": [], "process_loopback": self.state["process_loopback"]}
            )
        if path == "/api/wiretap/config" and isinstance(body, dict):
            en = bool(body.get("enabled", False))
            self.state["wiretap"]["enabled"] = en
            cnt = len(self.wiretap_events) if en else 0
            self.state["wiretap"]["buffered_count"] = cnt
            self.state["wiretap"]["latest_seq"] = cnt
            return self._ok({"wiretap": self.state["wiretap"]})
        if path == "/api/wiretap/clear":
            self.wiretap_events = []
            self.state["wiretap"]["buffered_count"] = 0
            self.state["wiretap"]["latest_seq"] = 0
            return self._ok({"wiretap": self.state["wiretap"]})
        if path == "/api/wiretap/events":
            return self._ok(
                {
                    "events": self.wiretap_events,
                    "buffered_count": len(self.wiretap_events),
                    "latest_seq": len(self.wiretap_events),
                }
            )
        if path in ("/api/bridge/pause", "/api/easy/pause"):
            paused = bool((body or {}).get("paused", not self.state["manual_pause"]))
            self.state["manual_pause"] = paused
            self.state["easy"]["manual_pause"] = paused
            return self._ok({"manual_pause": paused, "state": self.state})
        if path == "/api/audio/live/start":
            self.state["audio"]["live_haptics"]["running"] = True
            return self._ok({"running": True})
        if path == "/api/audio/live/stop":
            self.state["audio"]["live_haptics"]["running"] = False
            return self._ok({"running": False})
        if path == "/api/buyers-guide":
            return self._ok({"items": [], "sections": []})
        return self._ok({})


@pytest.fixture(scope="module")
def live_server() -> Generator[LiveUiServer, None, None]:
    srv = LiveUiServer()
    try:
        yield srv
    finally:
        srv.close()


@pytest.fixture(scope="module")
def ui_browser() -> Generator[Browser, None, None]:
    pw_sync = pytest.importorskip("playwright.sync_api")
    pw = pw_sync.sync_playwright().start()
    browser: Browser | None = None
    try:
        try:
            browser = pw.chromium.launch(channel="msedge", headless=True)
        except Exception:
            browser = pw.chromium.launch(headless=True)
        yield browser
    finally:
        if browser is not None:
            browser.close()
        pw.stop()


@contextlib.contextmanager
def open_page(
    browser: Browser,
    url: str,
    *,
    viewport: tuple[int, int] = (1280, 800),
    dpr: float = 1.0,
    forced_colors: Literal["active", "none", "null"] | None = "none",
    mode: str | None = None,
    theme: str | None = None,
    lang: str | None = None,
) -> Generator[tuple[BrowserContext, Page], None, None]:
    ctx = browser.new_context(
        viewport={"width": viewport[0], "height": viewport[1]},
        device_scale_factor=dpr,
        forced_colors=forced_colors,
    )
    try:
        init_parts: list[str] = []
        if mode is not None:
            init_parts.append(f"localStorage.setItem('dsb_ui_mode', {json.dumps(mode)});")
        if theme is not None:
            init_parts.append(f"localStorage.setItem('dsb_theme', {json.dumps(theme)});")
        if lang is not None:
            init_parts.append(f"localStorage.setItem('dsb_lang', {json.dumps(lang)});")
        if init_parts:
            ctx.add_init_script("\n".join(init_parts))
        page = ctx.new_page()
        page.set_default_timeout(15000)
        page.goto(url, wait_until="load")
        page.wait_for_load_state("networkidle", timeout=10000)
        yield ctx, page
    finally:
        ctx.close()


def find_requests(
    srv: LiveUiServer, method: str, path: str
) -> list[tuple[str, str, Any]]:
    return [r for r in srv.requests if r[0] == method.upper() and r[1] == path]


# ---------------------------------------------------------------------------
# 1. BUG-019: shouldKeepDisabled chaining & Mod Hub target_dir / fail-closed
# ---------------------------------------------------------------------------
def test_s2a_bug019_should_keep_disabled_and_mod_target(
    live_server: LiveUiServer, ui_browser: Browser
) -> None:
    live_server.reset_state()
    with open_page(ui_browser, live_server.base_url + "/", mode="pro") as (_ctx, page):
        page.wait_for_function(
            "() => Boolean(window.DSB && window.DSB.shouldKeepDisabled)"
        )
        live_server.state["connected"] = False
        live_server.state["power_guardian"]["can_disconnect_bt"] = False
        live_server.state["process_loopback"]["supported"] = False
        live_server.state["dsx"]["running"] = False
        live_server.push_ws()
        page.wait_for_function(
            """() => Boolean(
                document.getElementById('btn-health-l2')
                && document.getElementById('btn-eco-bt-disc')
                && document.getElementById('btn-fw3-pl-apply')
            )"""
        )
        locks = page.evaluate(
            """() => ({
                health: window.DSB.shouldKeepDisabled(document.getElementById('btn-health-l2')),
                bt: window.DSB.shouldKeepDisabled(document.getElementById('btn-eco-bt-disc')),
                pl: window.DSB.shouldKeepDisabled(document.getElementById('btn-fw3-pl-apply')),
                dsx: window.DSB.shouldKeepDisabled(document.getElementById('btn-dsx-weapon')),
            })"""
        )
        assert locks["health"] is True, f"Health Lab lock wiped: {locks}"
        assert locks["bt"] is True, f"Power Deck BT lock wiped: {locks}"
        assert locks["pl"] is True, f"Pro Lab Win10 lock wiped: {locks}"
        assert locks["dsx"] is True, f"DSX lock broken: {locks}"

        # Scan games on Tab 5 (Zero-PII strips install_dir), seed stale target_dir, select game
        page.click("#tab-btn-mods")
        page.locator("#tab-mods details.add-drawer:has(#install-target-dir) > summary").click()
        page.fill("#install-target-dir", r"D:\Games\StaleGameA")
        page.click("#tab-btn-profiles")
        page.click("#btn-scan-games")
        page.wait_for_selector("#installed-games-list button")
        page.locator("#installed-games-list button").first.click()
        page.click("#tab-btn-mods")
        assert page.input_value("#install-target-dir") == ""
        assert page.input_value("#install-game-id") == "rdr2"

        # Preview and install share identical precedence (manual target_dir wins over game_id)
        live_server.clear_requests()
        page.select_option("#install-mod-id", "rdr2_dsx_oldkrab")
        page.select_option("#install-game-id", "rdr2")
        page.fill("#install-target-dir", r"D:\Games\ManualTarget")
        page.click("#btn-mod-install")
        page.wait_for_selector("#dsb-confirm-dialog[open]")
        previews = find_requests(live_server, "POST", "/api/mods/preview")
        assert previews, "Expected preview POST before install"
        assert previews[-1][2].get("target_dir") == r"D:\Games\ManualTarget"
        page.click("#dsb-confirm-cancel")

        # Fail-closed when DSB_WIDGETS is absent
        live_server.clear_requests()
        page.evaluate("() => { delete window.DSB_WIDGETS; }")
        page.click("#btn-mod-install")
        page.wait_for_function("() => !document.getElementById('btn-mod-install').disabled")
        assert not find_requests(live_server, "POST", "/api/mods/install")


# ---------------------------------------------------------------------------
# 2. BUG-020: DSB_API.safeButtonAction, Event forwarding, RSSI & battery
# ---------------------------------------------------------------------------
def test_s2a_bug020_safe_btn_event_forwarding_rssi_battery(
    live_server: LiveUiServer, ui_browser: Browser
) -> None:
    live_server.reset_state()
    with open_page(ui_browser, live_server.base_url + "/", mode="simple") as (_ctx, page):
        page.wait_for_selector("#easy-btn-scan-games")
        has_api = page.evaluate(
            "() => typeof (window.DSB_API && window.DSB_API.safeButtonAction) === 'function'"
        )
        assert has_api is True

        gate = live_server.add_gate(
            "GET", "/api/easy/games/smart", body={"ok": True, "games": live_server.smart_games}
        )
        live_server.clear_requests()
        page.click("#easy-btn-scan-games")
        assert gate.entered.wait(timeout=5.0)
        in_flight = page.evaluate(
            """() => {
                const b = document.getElementById('easy-btn-scan-games');
                return {
                    disabled: b.disabled,
                    ariaBusy: b.getAttribute('aria-busy'),
                    dataBusy: b.getAttribute('data-busy'),
                };
            }"""
        )
        assert in_flight == {"disabled": True, "ariaBusy": "true", "dataBusy": "true"}
        page.evaluate("() => document.getElementById('easy-btn-scan-games').click()")
        gate.release.set()
        page.wait_for_function("() => !document.getElementById('easy-btn-scan-games').disabled")
        assert len(find_requests(live_server, "GET", "/api/easy/games/smart")) == 1

        ev_res = page.evaluate(
            """() => {
                let parentFired = false;
                let receivedType = null;
                const parent = document.createElement('div');
                parent.addEventListener('click', () => { parentFired = true; });
                const btn = document.createElement('button');
                btn.type = 'button';
                parent.append(btn);
                document.body.append(parent);
                btn.addEventListener('click', window.DSB.safeButtonAction(btn, (ev) => {
                    receivedType = ev ? ev.type : null;
                    if (ev) { ev.preventDefault(); ev.stopPropagation(); }
                }));
                const ev = new MouseEvent('click', { bubbles: true, cancelable: true });
                btn.dispatchEvent(ev);
                parent.remove();
                return {
                    receivedType,
                    defaultPrevented: ev.defaultPrevented,
                    parentFired,
                };
            }"""
        )
        assert ev_res == {
            "receivedType": "click",
            "defaultPrevented": True,
            "parentFired": False,
        }

        live_server.state["ds5_dongle"] = {
            "detected": True,
            "firmware_version": "0.8.0",
            "rssi_dbm": None,
        }
        live_server.state["battery_percent"] = 0
        live_server.state["battery_status"] = "unknown"
        live_server.state["conflicts"] = {
            "count": None,
            "items": [{"code": "ds4windows", "title": "DS4Windows"}],
        }
        live_server.push_ws()
        page.wait_for_function(
            "() => (document.getElementById('m-hw-meta')?.textContent || '').includes('0.8.0')"
        )
        assert "null dBm" not in (page.text_content("#m-hw-meta") or "")
        assert "null dBm" not in (page.text_content("#easy-dongle-badge") or "")
        bat_txt = page.text_content("#easy-live-battery-badge") or ""
        bat_cls = page.get_attribute("#easy-live-battery-badge", "class") or ""
        assert "0%" not in bat_txt and "—" in bat_txt
        assert "badge-info" in bat_cls and "badge-warn" not in bat_cls
        assert "hidden" not in (page.get_attribute("#easy-conflict-pill", "class") or "")

        live_server.state["battery_percent"] = None
        live_server.state["battery_status"] = "error"
        live_server.push_ws()
        page.wait_for_function(
            """() => (document.getElementById('easy-live-battery-badge')?.className || '')
                .includes('badge-error')"""
        )
        err_txt = (page.text_content("#easy-live-battery-badge") or "").lower()
        assert "0%" not in err_txt and ("ошиб" in err_txt or "error" in err_txt)


# ---------------------------------------------------------------------------
# 3. BUG-071: setMockModeUnified rollback preserves explicit_mock on 503
# ---------------------------------------------------------------------------
def test_s2a_bug071_mock_mode_rollback_preserves_explicit_mock(
    live_server: LiveUiServer, ui_browser: Browser
) -> None:
    live_server.reset_state()
    live_server.state["connected"] = True
    live_server.state["is_mock"] = True
    live_server.state["explicit_mock"] = True
    live_server.mock_mode_status = 503
    with open_page(ui_browser, live_server.base_url + "/", mode="pro") as (_ctx, page):
        page.wait_for_function(
            "() => Boolean(window.DSB?.lastSnapshot?.explicit_mock === true)"
        )
        before_explicit = page.evaluate(
            """async () => {
                const snap0 = window.DSB.lastSnapshot;
                const exitBtn = document.getElementById('btn-pro-mock-exit');
                if (exitBtn) exitBtn.click();
                return snap0.explicit_mock;
            }"""
        )
        page.wait_for_function(
            "() => !document.getElementById('banner-alert').classList.contains('hidden')"
        )
        after = page.evaluate(
            """() => ({
                explicit: window.DSB.lastSnapshot.explicit_mock,
                isMock: window.DSB.lastSnapshot.is_mock,
            })"""
        )
        assert before_explicit is True
        assert after["explicit"] is True and after["isMock"] is True


# ---------------------------------------------------------------------------
# 4. BUG-072: ru_errors.js safe lookups against Object.prototype keys
# ---------------------------------------------------------------------------
def test_s2a_bug072_ru_errors_prototype_key_safety(
    live_server: LiveUiServer, ui_browser: Browser
) -> None:
    live_server.reset_state()
    with open_page(ui_browser, live_server.base_url + "/", mode="simple") as (_ctx, page):
        page.wait_for_function("() => Boolean(window.DSB_RU)")
        failures = page.evaluate(
            """() => {
                const R = window.DSB_RU;
                const keys = ['constructor', 'toString', 'valueOf', '__proto__', 'hasOwnProperty'];
                const bad = [];
                for (const k of keys) {
                    const pairs = [
                        ['translateError', R.translateError(k)],
                        ['translateReason', R.translateReason(k)],
                        ['formatGrade', R.formatGrade(k)],
                        ['formatProfileName', R.formatProfileName({ id: k, name: k })],
                        ['formatSource', R.formatSource(k)],
                        ['formatVerdict', R.formatVerdict(k)],
                        ['formatDoctorLevel', R.formatDoctorLevel(k)],
                    ];
                    for (const [fn, val] of pairs) {
                        if (typeof val !== 'string' || val.includes('[native code]')) {
                            bad.push(`${fn}(${k})=${typeof val}`);
                        }
                    }
                    const c = R.translateConflict({ code: k });
                    if (!c || typeof c.title !== 'string' || typeof c.hint !== 'string') {
                        bad.push(`translateConflict(${k})=invalid`);
                    }
                }
                return bad;
            }"""
        )
        assert not failures, f"Prototype key lookup leaks: {failures}"


# ---------------------------------------------------------------------------
# 5. CONCURRENCY-044: easy_games_ui.js refresh() generation & aria-busy guard
# ---------------------------------------------------------------------------
def test_s2a_concurrency044_easy_games_refresh_generation_guard(
    live_server: LiveUiServer, ui_browser: Browser
) -> None:
    live_server.reset_state()
    with open_page(ui_browser, live_server.base_url + "/", mode="simple") as (ctx, page):
        cdp = ctx.new_cdp_session(page)
        cdp.send("Network.enable")
        cdp.send("Network.setCacheDisabled", {"cacheDisabled": True})
        page.wait_for_selector("#easy-games-list")
        stale_game = dict(live_server.smart_games[0], name="RDR2 (OLD_STALE)")
        fresh_game = dict(live_server.smart_games[0], name="RDR2 (FRESH_NEW)")
        gate_old = live_server.add_gate(
            "GET", "/api/easy/games/smart", body={"games": [stale_game]}
        )
        live_server.smart_games = [fresh_game]

        page.evaluate("() => { window._r1 = window.DSB_EASY_GAMES.refresh(); }")
        assert gate_old.entered.wait(timeout=5.0)
        page.evaluate("() => { window._r2 = window.DSB_EASY_GAMES.refresh(); }")
        page.wait_for_function(
            """() => (document.getElementById('easy-games-list')?.textContent || '')
                .includes('FRESH_NEW')"""
        )
        assert page.get_attribute("#easy-games-list", "aria-busy") == "true"

        gate_old.release.set()
        page.evaluate("async () => { await Promise.all([window._r1, window._r2]); }")
        txt = page.text_content("#easy-games-list") or ""
        assert "FRESH_NEW" in txt and "OLD_STALE" not in txt
        assert page.get_attribute("#easy-games-list", "aria-busy") == "false"


# ---------------------------------------------------------------------------
# 6. CONCURRENCY-045: A2T pushPatch gen guard & rollback safety
# ---------------------------------------------------------------------------
def test_s2a_concurrency045_a2t_push_patch_gen_guard_and_rollback(
    live_server: LiveUiServer, ui_browser: Browser
) -> None:
    live_server.reset_state()
    with open_page(ui_browser, live_server.base_url + "/", mode="pro") as (_ctx, page):
        page.click("#tab-btn-audio")
        page.wait_for_selector("#a2t-threshold")

        gate_fail = live_server.add_gate(
            "POST", "/api/audio-trigger", status=500, body={"error": "fail"}
        )
        page.evaluate(
            """() => {
                const inp = document.getElementById('a2t-threshold');
                inp.value = '0.55';
                inp.dispatchEvent(new Event('change', { bubbles: true }));
                document.getElementById('btn-a2t-save').click();
            }"""
        )
        assert gate_fail.entered.wait(timeout=5.0)
        page.evaluate(
            """() => {
                const inp = document.getElementById('a2t-threshold');
                inp.focus();
                inp.value = '0.77';
                inp.dispatchEvent(new Event('input', { bubbles: true }));
            }"""
        )
        gate_fail.release.set()
        page.wait_for_function(
            "() => !document.getElementById('banner-alert').classList.contains('hidden')"
        )
        assert page.input_value("#a2t-threshold") == "0.77"

        cfg_old = json.loads(json.dumps(live_server.state["audio_trigger"]))
        cfg_old["config"]["threshold"] = 0.41
        cfg_new = json.loads(json.dumps(live_server.state["audio_trigger"]))
        cfg_new["config"]["threshold"] = 0.82
        gate_slow = live_server.add_gate("POST", "/api/audio-trigger", body=cfg_old)
        live_server.state["audio_trigger"] = cfg_new

        page.evaluate(
            """() => {
                const inp = document.getElementById('a2t-threshold');
                inp.blur();
                inp.value = '0.41';
                inp.dispatchEvent(new Event('change', { bubbles: true }));
                document.getElementById('btn-a2t-save').click();
            }"""
        )
        assert gate_slow.entered.wait(timeout=5.0)
        page.evaluate(
            """() => {
                const b = document.getElementById('btn-a2t-save');
                b.disabled = false;
                b.removeAttribute('data-busy');
                const inp = document.getElementById('a2t-threshold');
                inp.value = '0.82';
                inp.dispatchEvent(new Event('change', { bubbles: true }));
                b.click();
            }"""
        )
        page.wait_for_function("() => document.getElementById('a2t-threshold').value === '0.82'")
        gate_slow.release.set()
        page.evaluate(
            "() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)))"
        )
        assert page.input_value("#a2t-threshold") == "0.82"


# ---------------------------------------------------------------------------
# 7. CONCURRENCY-046: power_deck_ui BT lock, TOCTOU & guardedPost editGen drop
# ---------------------------------------------------------------------------
def test_s2a_concurrency046_power_deck_bt_lock_toctou_and_guarded_post(
    live_server: LiveUiServer, ui_browser: Browser
) -> None:
    live_server.reset_state()
    live_server.state["connection_mode"] = "bluetooth"
    live_server.state["power_guardian"]["can_disconnect_bt"] = True
    live_server.state["power_guardian"]["bt_connected"] = True
    with open_page(ui_browser, live_server.base_url + "/", mode="pro") as (_ctx, page):
        page.wait_for_function(
            """() => Boolean(
                document.getElementById('btn-eco-bt-disc')
                && !document.getElementById('btn-eco-bt-disc').disabled
            )"""
        )

        live_server.clear_requests()
        page.click("#btn-eco-bt-disc")
        page.wait_for_selector("#dsb-confirm-dialog[open]")
        assert page.is_disabled("#btn-eco-bt-disc")
        live_server.push_ws()
        page.evaluate("() => new Promise((r) => requestAnimationFrame(r))")
        assert page.is_disabled("#btn-eco-bt-disc"), "Live BT snapshot cleared in-flight lock!"

        live_server.state["connected"] = False
        live_server.state["connection_mode"] = "usb"
        live_server.state["power_guardian"]["can_disconnect_bt"] = False
        live_server.state["power_guardian"]["bt_connected"] = False
        live_server.push_ws()
        page.click("#dsb-confirm-ok")
        page.wait_for_function("() => !document.getElementById('dsb-confirm-dialog').open")
        assert not find_requests(live_server, "POST", "/api/power-guardian/disconnect-bt")

        gate_stale = live_server.add_gate(
            "POST",
            "/api/hardware-deck/config",
            body={"hardware_deck": {"enabled": True, "actions_total": 111}},
        )
        live_server.state["hardware_deck"] = {"enabled": False, "actions_total": 222}
        page.click("#btn-deck-save")
        assert gate_stale.entered.wait(timeout=5.0)
        page.evaluate(
            """() => {
                const b = document.getElementById('btn-deck-save');
                b.disabled = false;
                b.removeAttribute('data-busy');
                const chk = document.getElementById('deck-enabled');
                if (chk) {
                    chk.checked = !chk.checked;
                    chk.dispatchEvent(new Event('change', { bubbles: true }));
                }
                b.click();
            }"""
        )
        page.wait_for_function(
            "() => (document.getElementById('fw2-deck-card')?.textContent || '').includes('222')"
        )
        gate_stale.release.set()
        page.evaluate(
            "() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)))"
        )
        card_txt = page.text_content("#fw2-deck-card") or ""
        assert "222" in card_txt and "111" not in card_txt


# ---------------------------------------------------------------------------
# 8. CONCURRENCY-047: pro_lab_ui Multi-Pad & Wiretap races
# ---------------------------------------------------------------------------
def test_s2a_concurrency047_pro_lab_multipad_wiretap_races(
    live_server: LiveUiServer, ui_browser: Browser
) -> None:
    live_server.reset_state()
    with open_page(ui_browser, live_server.base_url + "/", mode="pro") as (_ctx, page):
        page.wait_for_selector("#fw3-multipad-card .fw3-slot-btn")
        p2_snap = json.loads(json.dumps(live_server.state["multi_pad"]))
        p2_snap["active_slot"] = 1
        gate_p2 = live_server.add_gate(
            "POST", "/api/controllers/active-slot", body={"multi_pad": p2_snap}
        )
        slots = page.locator("#fw3-multipad-card .fw3-slot-btn")
        slots.nth(1).click()
        assert gate_p2.entered.wait(timeout=5.0)
        slots.nth(2).click()
        page.wait_for_function(
            "() => !document.querySelectorAll('#fw3-multipad-card .fw3-slot-btn')[2].disabled"
        )
        gate_p2.release.set()
        page.wait_for_function(
            "() => !document.querySelectorAll('#fw3-multipad-card .fw3-slot-btn')[1].disabled"
        )
        assert page.text_content("#fw3-mp-active-lbl") == "P3"
        assert slots.nth(2).get_attribute("aria-pressed") == "true"
        assert slots.nth(0).get_attribute("aria-pressed") == "false"

        live_server.clear_requests()
        page.click("#btn-fw3-mp-apply-profile")
        page.wait_for_function(
            "() => !document.getElementById('btn-fw3-mp-apply-profile').disabled"
        )
        prof_posts = find_requests(live_server, "POST", "/api/controllers/slot-profile")
        assert prof_posts and prof_posts[-1][2].get("slot_id") == 2

        # Wiretap clear race: mid-clear snapshot GET must not repopulate ghost events
        page.click("#tab-btn-dsx")
        page.wait_for_selector("#fw3-wt-enabled")
        page.click("#fw3-wt-enabled")
        page.wait_for_function(
            "() => (document.getElementById('fw3-wt-log')?.textContent || '').includes('EVT_1')"
        )
        gate_clear = live_server.add_gate(
            "POST",
            "/api/wiretap/clear",
            body={"wiretap": {"enabled": True, "buffered_count": 0, "latest_seq": 0}},
        )
        gate_ghost = live_server.add_gate(
            "GET",
            "/api/wiretap/events",
            body={
                "events": [{"id": 99, "ts": 9.0, "channel": "hid_out", "summary": "GHOST_EVENT"}],
                "buffered_count": 1,
                "latest_seq": 99,
            },
        )
        page.click("#btn-fw3-wt-clear")
        if page.get_attribute("#btn-fw3-wt-clear", "data-confirm-armed") == "true":
            page.click("#btn-fw3-wt-clear")
        assert gate_clear.entered.wait(timeout=5.0)
        live_server.state["wiretap"]["enabled"] = True
        live_server.state["wiretap"]["buffered_count"] = 1
        live_server.state["wiretap"]["latest_seq"] = 99
        live_server.push_ws()
        gate_clear.release.set()
        gate_ghost.release.set()
        page.wait_for_function("() => !document.getElementById('btn-fw3-wt-clear').disabled")
        page.evaluate(
            "() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)))"
        )
        assert "GHOST_EVENT" not in (page.text_content("#fw3-wt-log") or "")

        # Wiretap toggle ON(slow) -> OFF(fast) out-of-order
        page.click("#fw3-wt-enabled")
        page.wait_for_function("() => !document.getElementById('fw3-wt-enabled').checked")
        gate_on = live_server.add_gate(
            "POST",
            "/api/wiretap/config",
            body={"wiretap": {"enabled": True, "buffered_count": 2, "latest_seq": 2}},
        )
        live_server.clear_requests()
        page.evaluate(
            """() => {
                const c = document.getElementById('fw3-wt-enabled');
                c.checked = true;
                c.dispatchEvent(new Event('change', { bubbles: true }));
            }"""
        )
        assert gate_on.entered.wait(timeout=5.0)
        page.evaluate(
            """() => {
                const c = document.getElementById('fw3-wt-enabled');
                c.checked = false;
                c.dispatchEvent(new Event('change', { bubbles: true }));
            }"""
        )
        page.wait_for_function("() => document.getElementById('fw3-wt-enabled').checked === false")
        gate_on.release.set()
        page.evaluate(
            "() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)))"
        )
        assert page.is_checked("#fw3-wt-enabled") is False


# ---------------------------------------------------------------------------
# 9. CONCURRENCY-048: Backup import guards & yield checkbox race
# ---------------------------------------------------------------------------
def test_s2a_concurrency048_backup_import_and_yield_checkbox_race(
    live_server: LiveUiServer, ui_browser: Browser
) -> None:
    live_server.reset_state()
    with open_page(ui_browser, live_server.base_url + "/", mode="pro") as (_ctx, page):
        page.click("#tab-btn-profiles")
        page.wait_for_selector("#config-import-file", state="attached")

        live_server.clear_requests()
        page.set_input_files(
            "#config-import-file",
            {
                "name": "huge.json",
                "mimeType": "application/json",
                "buffer": b"{" + b" " * 520_000 + b"}",
            },
        )
        page.wait_for_function(
            """() => !document.getElementById('banner-alert').classList.contains('hidden')
                || Boolean(document.getElementById('dsb-confirm-dialog')?.open)"""
        )
        assert not find_requests(live_server, "POST", "/api/config/import")
        assert "hidden" not in (page.get_attribute("#banner-alert", "class") or "")

        page.set_input_files(
            "#config-import-file",
            {"name": "arr.json", "mimeType": "application/json", "buffer": b"[]"},
        )
        page.evaluate("() => new Promise((r) => requestAnimationFrame(r))")
        assert not find_requests(live_server, "POST", "/api/config/import")

        gate_imp = live_server.add_gate(
            "POST", "/api/config/import", body={"counts": {"profiles": 1}}
        )
        page.set_input_files(
            "#config-import-file",
            {"name": "ok1.json", "mimeType": "application/json", "buffer": b'{"version":1}'},
        )
        assert gate_imp.entered.wait(timeout=5.0)
        page.set_input_files(
            "#config-import-file",
            {"name": "ok2.json", "mimeType": "application/json", "buffer": b'{"version":2}'},
        )
        gate_imp.release.set()
        page.wait_for_selector("#dsb-confirm-dialog[open]")
        page.click("#dsb-confirm-cancel")
        assert len(find_requests(live_server, "POST", "/api/config/import")) == 1

        # renderYieldGamesList skips in-flight checkbox & failure restores !desired
        page.click("#tab-btn-overview")
        page.wait_for_selector("#conn-yield-list [data-dynamic-yield] input[type='checkbox']")
        dyn_sel = "#conn-yield-list [data-dynamic-yield] input[type='checkbox']"
        gid = page.locator("#conn-yield-list [data-dynamic-yield]").first.get_attribute(
            "data-dynamic-yield"
        )
        assert gid
        gate_y = live_server.add_gate(
            "POST", f"/api/easy/games/{gid}/yield", status=500, body={"error": "err"}
        )
        page.locator(dyn_sel).first.check()
        assert gate_y.entered.wait(timeout=5.0)
        page.evaluate("() => window.DSB_WIDGETS.renderYieldGamesList([], true)")
        assert page.locator(dyn_sel).first.is_checked() is True
        gate_y.release.set()
        page.wait_for_function(
            """() => !document.querySelector(
                '#conn-yield-list [data-dynamic-yield] input[type=checkbox]'
            ).disabled"""
        )
        assert page.locator(dyn_sel).first.is_checked() is False


# ---------------------------------------------------------------------------
# 10. UX-001: OBS overlay layouts overflow & theme opacity/blur tokens
# ---------------------------------------------------------------------------
def test_s2a_ux001_overlay_layouts_overflow_and_theme_opacity_blur(
    live_server: LiveUiServer, ui_browser: Browser
) -> None:
    live_server.reset_state()
    for layout in ("strip", "bar"):
        url = f"{live_server.base_url}/overlay?layout={layout}&show=triggers,haptics,pad&lang=en"
        with open_page(ui_browser, url, viewport=(1280, 800)) as (_ctx, page):
            page.wait_for_selector("#ov-sec-pad")
            box = page.evaluate(
                """() => {
                    const r = (id) => document.getElementById(id).getBoundingClientRect();
                    return {
                        root: r('hud-root'),
                        sec: r('ov-sec-pad'),
                        act: r('ov-pad-act'),
                        svg: r('ov-pad-svg'),
                    };
                }"""
            )
            assert box["act"]["right"] <= box["sec"]["right"] + 1.5, f"{layout}: {box}"
            assert box["act"]["right"] <= box["root"]["right"] + 1.5, f"{layout}: {box}"
            assert box["svg"]["right"] <= box["sec"]["right"] + 1.5, f"{layout}: {box}"

    compact_url = f"{live_server.base_url}/overlay?layout=compact&lang=en"
    with open_page(ui_browser, compact_url, viewport=(320, 260)) as (_ctx, page):
        page.wait_for_selector("#ov-gyro-val")
        box = page.evaluate(
            """() => {
                const r = (id) => document.getElementById(id).getBoundingClientRect();
                return { root: r('hud-root'), sec: r('ov-sec-gyro'), val: r('ov-gyro-val') };
            }"""
        )
        assert box["val"]["right"] <= box["sec"]["right"] + 1.5, f"compact gyro: {box}"
        assert box["val"]["right"] <= box["root"]["right"] + 1.5, f"compact root: {box}"

    for vp in ((360, 800), (480, 240)):
        url = f"{live_server.base_url}/overlay?layout=full&show=triggers,haptics,gyro,pad"
        with open_page(ui_browser, url, viewport=vp) as (_ctx, page):
            page.wait_for_selector("#hud-root")
            ovf = page.evaluate(
                """() => ({
                    sw: document.documentElement.scrollWidth,
                    iw: window.innerWidth,
                    right: document.getElementById('hud-root').getBoundingClientRect().right,
                })"""
            )
            assert ovf["sw"] <= ovf["iw"] + 2 and ovf["right"] <= ovf["iw"] + 2, f"{vp}: {ovf}"

    for theme in ("minimal", "esports", "chroma"):
        u25 = f"{live_server.base_url}/overlay?theme={theme}&opacity=25&blur=1"
        u100 = f"{live_server.base_url}/overlay?theme={theme}&opacity=100&blur=0"
        with open_page(ui_browser, u25) as (_ctx, p25):
            st25 = p25.evaluate(
                """() => {
                    const s = getComputedStyle(document.getElementById('hud-root'));
                    return { bg: s.backgroundColor, bf: s.backdropFilter };
                }"""
            )
        with open_page(ui_browser, u100) as (_ctx, p100):
            st100 = p100.evaluate(
                """() => {
                    const s = getComputedStyle(document.getElementById('hud-root'));
                    return { bg: s.backgroundColor, bf: s.backdropFilter };
                }"""
            )
        assert st25["bg"] != st100["bg"], f"{theme} ignored opacity: {st25} vs {st100}"
        assert st25["bf"] not in ("", "none"), f"{theme} ignored blur=1: {st25}"


# ---------------------------------------------------------------------------
# 11. UX-002: [data-confirm-armed="true"] cascade in Dark & Light themes
# ---------------------------------------------------------------------------
def test_s2a_ux002_confirm_armed_css_layer_cascade_dark_and_light(
    live_server: LiveUiServer, ui_browser: Browser
) -> None:
    live_server.reset_state()
    for theme in ("dark", "light"):
        with open_page(ui_browser, live_server.base_url + "/", theme=theme) as (_ctx, page):
            res = page.evaluate(
                """() => {
                    const b = document.createElement('button');
                    b.className = 'btn btn-danger-outline btn-xs';
                    b.textContent = 'Rollback';
                    document.body.append(b);
                    const s0 = getComputedStyle(b);
                    const unarmed = {
                        bg: s0.backgroundColor,
                        img: s0.backgroundImage,
                        color: s0.color,
                    };
                    b.setAttribute('data-confirm-armed', 'true');
                    const s1 = getComputedStyle(b);
                    const armed = {
                        bg: s1.backgroundColor,
                        img: s1.backgroundImage,
                        color: s1.color,
                    };
                    b.remove();
                    return { unarmed, armed };
                }"""
            )
            diff_bg = res["armed"]["bg"] != res["unarmed"]["bg"]
            diff_img = res["armed"]["img"] != res["unarmed"]["img"]
            assert diff_bg or diff_img, f"{theme} armed state overridden: {res}"
            assert res["armed"]["color"] == "rgb(255, 255, 255)", f"{theme}: {res}"


# ---------------------------------------------------------------------------
# 12. UX-003: EN localization completeness & zero telemetry revert
# ---------------------------------------------------------------------------
def test_s2a_ux003_en_localization_completeness_and_zero_revert(
    live_server: LiveUiServer, ui_browser: Browser
) -> None:
    live_server.reset_state()
    with open_page(
        ui_browser, live_server.base_url + "/", mode="simple", lang="en"
    ) as (_ctx, page):
        page.wait_for_function("() => document.documentElement.lang === 'en'")
        live_server.push_ws()
        page.evaluate(
            "() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)))"
        )
        pills = (
            "#easy-live-conn-badge",
            "#easy-active-preset-badge",
            "#easy-l2-stop",
            "#easy-r2-stop",
            "#easy-live-status",
        )
        for sel in pills:
            txt = page.text_content(sel) or ""
            assert not CYRILLIC_RE.search(txt), f"EN pill reverted to RU on {sel}: {txt!r}"

        page.click("#easy-btn-couch")
        couch_txt = page.text_content("#easy-couch-panel") or ""
        assert not CYRILLIC_RE.search(couch_txt), f"RU in #easy-couch-panel: {couch_txt!r}"
        page.click("#easy-btn-help")
        help_txt = page.text_content("#easy-help-drawer") or ""
        assert not CYRILLIC_RE.search(help_txt), f"RU in #easy-help-drawer: {help_txt!r}"

        page.click("#easy-mode-pro")
        page.click("#tab-btn-audio")
        assert page.get_attribute("#a2t-card", "lang") == "en"
        a2t_txt = page.text_content("#a2t-card") or ""
        assert not CYRILLIC_RE.search(a2t_txt), f"RU in #a2t-card: {a2t_txt!r}"
