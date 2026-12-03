"""Strict allowlisted guided repair actions for System Doctor (Layer 2b — zero shell exec)."""

from __future__ import annotations

import os
import sys
from collections.abc import Mapping, Sequence
from typing import Any, Literal

from dualsense_bridge.audio.endpoint_volume import set_dualsense_endpoint_volume
from dualsense_bridge.data import load_json_resource
from dualsense_bridge.doctor._scrub import _scrub_pii_text

DoctorActionId = Literal[
    "open_windows_sound",
    "open_windows_bluetooth",
    "open_windows_startup",
    "open_steam_game_properties",
    "fix_dualsense_haptics_volume",
    "fix_dualsense_mic_gain",
]

ALLOWED_DOCTOR_ACTIONS: frozenset[str] = frozenset(
    {
        "open_windows_sound",
        "open_windows_bluetooth",
        "open_windows_startup",
        "open_steam_game_properties",
        "fix_dualsense_haptics_volume",
        "fix_dualsense_mic_gain",
    }
)

_WINDOWS_SETTINGS_ACTIONS: Mapping[str, tuple[str, str]] = {
    "open_windows_sound": (
        "ms-settings:sound",
        "Открыты «Параметры звука» Windows.",
    ),
    "open_windows_bluetooth": (
        "ms-settings:bluetooth",
        "Открыт раздел «Bluetooth и устройства» в Параметрах Windows.",
    ),
    "open_windows_startup": (
        "ms-settings:startupapps",
        "Открыт раздел «Автозагрузка» в Параметрах Windows.",
    ),
}
_ALLOWED_SETTINGS_URIS: frozenset[str] = frozenset(
    uri for uri, _msg in _WINDOWS_SETTINGS_ACTIONS.values()
)


def _lookup_catalog_steam_title(steam_app_id: int, catalog_games: Sequence[Any]) -> str | None:
    entries: Sequence[Any] = catalog_games
    if not entries:
        raw = load_json_resource("games_catalog.json")
        entries = raw if isinstance(raw, list) else ()
    for entry in entries:
        if isinstance(entry, Mapping):
            raw_id = entry.get("steam_app_id")
            raw_title = entry.get("title")
        else:
            raw_id = getattr(entry, "steam_app_id", None)
            raw_title = getattr(entry, "title", None)
        if isinstance(raw_id, int) and not isinstance(raw_id, bool) and raw_id == steam_app_id:
            title = _scrub_pii_text(str(raw_title or "")).strip()
            return title or f"Steam App {steam_app_id}"
    return None


def _run_windows_settings_action(action: str) -> dict[str, object]:
    uri, ok_msg = _WINDOWS_SETTINGS_ACTIONS[action]
    if uri not in _ALLOWED_SETTINGS_URIS:
        raise ValueError(f"Disallowed settings URI: {uri!r}")
    if sys.platform != "win32":
        return {
            "ok": False,
            "action": action,
            "message_ru": "Открытие системных настроек доступно только в Windows.",
            "changed": False,
        }
    startfile_fn = getattr(os, "startfile", None)
    if not callable(startfile_fn):
        return {
            "ok": False,
            "action": action,
            "message_ru": "Системный вызов открытия настроек Windows недоступен.",
            "changed": False,
        }
    try:
        startfile_fn(uri)
    except OSError as exc:
        err = _scrub_pii_text(str(exc))
        return {
            "ok": False,
            "action": action,
            "message_ru": f"Не удалось открыть Параметры Windows: {err}",
            "changed": False,
        }
    return {"ok": True, "action": action, "message_ru": ok_msg, "changed": False}


def _run_steam_properties_guide(
    steam_app_id: int | None, catalog_games: Sequence[Any]
) -> dict[str, object]:
    """Provide safe read-only Steam Controller instructions (R-05: never launches steam://)."""
    if (
        steam_app_id is None
        or isinstance(steam_app_id, bool)
        or not isinstance(steam_app_id, int)
        or steam_app_id <= 0
    ):
        return {
            "ok": False,
            "action": "open_steam_game_properties",
            "message_ru": "Укажите корректный положительный Steam App ID из каталога игр.",
            "changed": False,
        }
    title = _lookup_catalog_steam_title(steam_app_id, catalog_games)
    if title is None:
        return {
            "ok": False,
            "action": "open_steam_game_properties",
            "message_ru": (
                f"Steam App ID {steam_app_id} не найден в проверенном каталоге DualSense Bridge."
            ),
            "changed": False,
        }
    return {
        "ok": True,
        "action": "open_steam_game_properties",
        "message_ru": (
            f"Для «{title}» (Steam App {steam_app_id}): откройте Библиотеку Steam → "
            "ПКМ по игре → Свойства → Контроллер → выберите «Отключить систему ввода Steam»."
        ),
        "changed": False,
    }


def _run_volume_fix_action(action: str) -> dict[str, object]:
    is_mic = action == "fix_dualsense_mic_gain"
    direction: Literal["render", "capture"] = "capture" if is_mic else "render"
    target = 0.80 if is_mic else 0.85
    pct = 80 if is_mic else 85
    kind = "микрофон" if is_mic else "4-канальный USB-аудиовыход"
    try:
        res = set_dualsense_endpoint_volume(direction, target_scalar=target, unmute=True)
    except (OSError, RuntimeError) as exc:
        err_note = _scrub_pii_text(str(exc))
        return {
            "ok": False,
            "action": action,
            "message_ru": f"Не удалось настроить {kind} DualSense: {err_note}",
            "changed": False,
        }
    ok = bool(res.get("ok"))
    changed = bool(res.get("changed"))
    if ok:
        if is_mic:
            msg = (
                f"Уровень микрофона DualSense поднят до {pct}% и снято отключение звука (mute)."
                if changed
                else f"Микрофон DualSense уже активен и настроен (громкость ≥ {pct}%)."
            )
        else:
            msg = (
                f"Громкость 4-канального аудио DualSense повышена до {pct}% и звук включён."
                if changed
                else f"Аудиовыход DualSense уже включён с достаточной громкостью (≥ {pct}%)."
            )
        return {"ok": True, "action": action, "message_ru": msg, "changed": changed}
    err_raw = res.get("error")
    err_note = f" ({_scrub_pii_text(str(err_raw))})" if err_raw else ""
    return {
        "ok": False,
        "action": action,
        "message_ru": f"Активный {kind} DualSense не найден или недоступен{err_note}.",
        "changed": False,
    }


def execute_doctor_action(
    action: DoctorActionId,
    *,
    steam_app_id: int | None = None,
    catalog_games: Sequence[Any] = (),
) -> dict[str, object]:
    """Execute one strictly allowlisted guided System Doctor repair action."""
    if not isinstance(action, str) or action not in ALLOWED_DOCTOR_ACTIONS:
        raise ValueError(f"Unsupported doctor action: {action!r}")
    if action in _WINDOWS_SETTINGS_ACTIONS:
        return _run_windows_settings_action(action)
    if action == "open_steam_game_properties":
        return _run_steam_properties_guide(steam_app_id, catalog_games)
    return _run_volume_fix_action(action)


__all__ = [
    "ALLOWED_DOCTOR_ACTIONS",
    "DoctorActionId",
    "execute_doctor_action",
]
